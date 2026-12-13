"""Prompt-Recon's safe command-line interface."""

from __future__ import annotations

import argparse
import stat
import sys
import warnings
from pathlib import Path

from .baseline import compare_baseline, load_baseline, write_baseline, write_baseline_entries
from .config import load_config
from .core import build_ignore_spec, scan_worktree
from .git import GitError, repo_root, scan_history, scan_staged
from .models import Rule, ScanOptions, ScanResult
from .remediation import apply_python_patch, plan_python_patch
from .reporters import render_report
from .rules.defaults import builtin_rules


def _rules(config, rules_dir: str | None) -> tuple[Rule, ...]:
    if rules_dir:
        warnings.warn("--rules-dir executes Python and is deprecated; use [[rule]] in .promptrecon.toml", stacklevel=2)
    rules = list(builtin_rules()) + list(config.rules)
    return tuple(rule for rule in rules if rule.id not in config.disabled_rules)


def _scan_with_rules(args: argparse.Namespace, *, use_baseline: bool = True) -> tuple[ScanResult, tuple[Rule, ...]]:
    target = Path(getattr(args, "directory", None) or getattr(args, "path", None) or ".")
    if not target.exists():
        raise ValueError(f"scan target does not exist: {target}")
    if not target.is_file() and not target.is_dir():
        raise ValueError(f"scan target is not a file or directory: {target}")
    config_root = target.parent if target.is_file() else target
    config_path = Path(args.config) if args.config else config_root / ".promptrecon.toml"
    config = load_config(config_path)
    baseline = load_baseline(Path(args.baseline)) if use_baseline and args.baseline else None
    options = ScanOptions(root=target, max_file_size=config.max_file_size, source="worktree")
    rules = _rules(config, args.rules_dir)
    ignore_spec = build_ignore_spec(config_root, list(config.excludes))
    git_root = config_root
    if args.staged:
        result = scan_staged(git_root, options, rules, ignore_spec, baseline)
    elif args.history:
        result = scan_history(git_root, options, rules, ignore_spec, baseline, args.ref)
    else:
        result = scan_worktree(options, rules, ignore_spec, baseline)
    return result, rules


def _scan(args: argparse.Namespace, *, use_baseline: bool = True) -> ScanResult:
    result, _ = _scan_with_rules(args, use_baseline=use_baseline)
    return result


def cmd_scan(args: argparse.Namespace) -> int:
    result, rules = _scan_with_rules(args)
    fmt = args.format
    output = args.output
    for legacy, legacy_format in ((args.jsonl, "jsonl"), (args.csv, "csv"), (args.md, "markdown")):
        if legacy:
            if args.format != "console" or args.output:
                raise ValueError("legacy output flags cannot be combined with --format/--output")
            fmt, output = legacy_format, legacy
    render_report(result, fmt, output, rules=rules)
    if result.errors:
        return 2
    return 1 if result.findings else 0


def cmd_baseline(args: argparse.Namespace) -> int:
    baseline_path = Path(args.baseline)
    existing = None
    if args.action in ("update", "audit", "prune", "diff"):
        existing = load_baseline(
            baseline_path,
            require_exists=args.action in ("audit", "prune", "diff"),
        )

    result = _scan(args, use_baseline=False)
    if result.errors:
        for error in result.errors:
            print(f"Prompt-Recon error: {error}", file=sys.stderr)
        return 2

    if args.action == "create":
        write_baseline(baseline_path, result.findings, force=args.force)
        print(f"Wrote {len({finding.fingerprint for finding in result.findings})} fingerprint(s) to {baseline_path}.")
        return 0

    assert existing is not None
    diff = compare_baseline(existing, result.findings)
    if args.action == "update":
        entries = diff.active | diff.added
        write_baseline_entries(baseline_path, entries, force=True)
        print(
            f"Updated baseline: wrote {len(entries)} fingerprint(s); "
            f"active/retained={len(diff.active)}, added={len(diff.added)}, "
            f"removed/stale={len(diff.stale)}."
        )
        return 0
    if args.action == "prune":
        write_baseline_entries(baseline_path, diff.active, force=True)
        print(
            f"Pruned {len(diff.stale)} stale fingerprint(s); "
            f"active/remaining={len(diff.active)}; "
            f"left {len(diff.added)} new fingerprint(s) unbaselined."
        )
        return 0
    if args.action == "audit":
        print(
            f"Baseline contains {len(existing.entries)} fingerprint(s); "
            f"active={len(diff.active)}, stale={len(diff.stale)}, new={len(diff.added)}."
        )
        return 1 if diff.added else 0

    print(f"Baseline diff: active={len(diff.active)}, added={len(diff.added)}, stale={len(diff.stale)}.")
    for fingerprint in sorted(diff.active):
        print(f"  = {fingerprint[:12]}")
    for fingerprint in sorted(diff.added):
        print(f"+ {fingerprint[:12]}")
    for fingerprint in sorted(diff.stale):
        print(f"- {fingerprint[:12]}")
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    root = repo_root(Path.cwd())
    hook = root / ".git" / "hooks" / "pre-commit"
    marker = "# Managed by Prompt-Recon"
    if args.action == "run":
        namespace = argparse.Namespace(directory=str(root), config=None, baseline=None, staged=True, history=False, ref="--all", rules_dir=None, format="console", output=None, jsonl=None, csv=None, md=None)
        result = _scan(namespace)
        for finding in result.findings:
            print(f"[BLOCKED] {finding.path}: {finding.rule_id}:{finding.line} {finding.redacted}")
        if result.findings:
            print(f"\nBlocked {len({item.path for item in result.findings})} file(s). Use --no-verify to bypass.")
            return 1
        return 0
    if args.action == "uninstall":
        if hook.exists() and marker in hook.read_text(encoding="utf-8", errors="replace"):
            hook.unlink()
            print(f"Removed {hook}")
            return 0
        raise ValueError("no Prompt-Recon managed hook is installed")
    if hook.exists() and marker not in hook.read_text(encoding="utf-8", errors="replace") and not args.force:
        raise ValueError("an existing hook was not installed by Prompt-Recon; use --force only after backing it up")
    package_root = Path(__file__).resolve().parent.parent
    content = "\n".join(("#!/bin/sh", marker, f'export PYTHONPATH="{package_root}:$PYTHONPATH"', f'cd "{root}"', f'exec "{sys.executable}" -m promptrecon.hooks.pre_commit')) + "\n"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(content, encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed {hook}")
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    preview = plan_python_patch(
        Path(args.file),
        line=args.line,
        snippet=args.snippet,
        env_var=args.env_var or "SECURE_PROMPT_KEY",
    )
    print(preview.diff_preview)
    if args.apply:
        apply_python_patch(preview)
        print("Applied safe replacement.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prompt-Recon: offline secrets scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a worktree, staging area, or Git history")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("-d", "--directory", dest="directory")
    mode = scan.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--history", action="store_true")
    scan.add_argument("--ref", default="--all")
    scan.add_argument("--config")
    scan.add_argument("--baseline")
    scan.add_argument("--rules-dir")
    scan.add_argument("--format", choices=("console", "json", "jsonl", "csv", "markdown", "sarif"), default="console")
    scan.add_argument("--output")
    scan.add_argument("--jsonl")
    scan.add_argument("--csv")
    scan.add_argument("--md")
    baseline = sub.add_parser("baseline", help="create, update, audit, prune, or diff a baseline")
    baseline.add_argument("action", choices=("create", "update", "audit", "prune", "diff"))
    baseline.add_argument("path", nargs="?", default=".")
    baseline.add_argument("--baseline", default=".promptrecon.baseline.json")
    baseline.add_argument("--force", action="store_true")
    baseline.add_argument("--config")
    baseline.add_argument("--rules-dir")
    baseline.add_argument("--staged", action="store_true")
    baseline.add_argument("--history", action="store_true")
    baseline.add_argument("--ref", default="--all")
    hook = sub.add_parser("hook", help="manage a Git pre-commit hook")
    hook.add_argument("action", choices=("run", "install", "uninstall"))
    hook.add_argument("--force", action="store_true")
    patch = sub.add_parser("patch", help="preview or safely apply a Python assignment replacement")
    patch.add_argument("file")
    patch.add_argument("snippet", nargs="?")
    patch.add_argument("--line", type=int)
    patch.add_argument("--env-var")
    patch.add_argument("--apply", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            code = cmd_scan(args)
        elif args.command == "baseline":
            code = cmd_baseline(args)
        elif args.command == "hook":
            code = cmd_hook(args)
        else:
            code = cmd_patch(args)
    except (ValueError, OSError, GitError) as exc:
        print(f"Prompt-Recon error: {exc}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
