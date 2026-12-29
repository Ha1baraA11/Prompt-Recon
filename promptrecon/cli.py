"""Prompt-Recon's safe command-line interface."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import stat
import sys
import tempfile
import warnings
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .baseline import BaselineScope, compare_baseline, load_baseline, write_baseline, write_baseline_entries
from .config import Config, load_config, load_config_bytes
from .context import ScanContext, baseline_owner_root, resolve_scan_context
from .core import (
    LayeredIgnoreMatcher,
    build_ignore_spec,
    load_worktree_ignores,
    normalize_ignore_text,
    read_worktree_ignore_file_texts,
    scan_worktree,
)
from .git import (
    GitError,
    pre_commit_hook_path,
    read_staged_blob,
    repo_root,
    scan_history,
    scan_staged,
    staged_ignore_file_texts,
)
from .models import Rule, ScanOptions, ScanResult, Severity
from .remediation import apply_python_patch, plan_python_patch
from .reporters import render_report
from .rules.defaults import builtin_rules

_DEFAULT_BUILD_IGNORE_SPEC = build_ignore_spec


def _rules(config, rules_dir: str | None) -> tuple[Rule, ...]:
    if rules_dir:
        warnings.warn("--rules-dir executes Python and is deprecated; use [[rule]] in .promptrecon.toml", stacklevel=2)
    rules = list(builtin_rules()) + list(config.rules)
    return tuple(rule for rule in rules if rule.id not in config.disabled_rules)


def _config_fingerprint(config: Config, root: Path, ignore_texts: dict[str, str] | None = None) -> str:
    if ignore_texts is None:
        ignore_texts = read_worktree_ignore_file_texts(root, config.excludes)
    from .rules.defaults import builtin_rules
    def rule_data(rule: Rule) -> dict[str, object]:
        return {"id": rule.id, "description": rule.description, "pattern": rule.pattern,
                "severity": rule.severity.value, "confidence": rule.confidence, "secret_group": rule.secret_group}
    builtin = sorted((rule_data(rule) for rule in builtin_rules()), key=lambda item: str(item["id"]))
    normalized_ignores = {
        name: hashlib.sha256(normalize_ignore_text(text).encode("utf-8")).hexdigest()
        for name, text in sorted(ignore_texts.items())
    }
    value = {"max_file_size": config.max_file_size, "excludes": list(config.excludes),
             "disabled_rules": sorted(config.disabled_rules),
             "custom_rules": sorted((rule_data(rule) for rule in config.rules), key=lambda item: str(item["id"])),
             "builtin_rules_digest": hashlib.sha256(json.dumps(builtin, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
             "ignore_digests": normalized_ignores}
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()



def _scan_with_rules(args: argparse.Namespace, *, use_baseline: bool = True) -> tuple[ScanResult, tuple[Rule, ...]]:
    target = Path(getattr(args, "directory", None) or getattr(args, "path", None) or ".")
    context = getattr(args, "_scan_context", None)
    if context is None:
        context = resolve_scan_context(
            target,
            config_arg=getattr(args, "config", None),
            baseline_arg=getattr(args, "baseline", None),
            staged=bool(getattr(args, "staged", False)),
            history=bool(getattr(args, "history", False)),
            ref=getattr(args, "ref", None),
        )
        args._scan_context = context
    config_path = context.config_path
    if args.staged and not getattr(args, "config", None):
        staged_config = read_staged_blob(context.project_root, ".promptrecon.toml")
        config = load_config_bytes(staged_config, "index:.promptrecon.toml") if staged_config is not None else Config()
        config_source = "Git index" if staged_config is not None else "Built-in defaults"
        config_display_path = "index:.promptrecon.toml"
        config_state = "found" if staged_config is not None else "not found; using defaults"
    else:
        config = load_config(config_path, require_exists=bool(getattr(args, "config", None)))
        config_found = config_path.is_file()
        config_source = "File" if config_found else "Built-in defaults"
        config_display_path = str(config_path)
        config_state = "found" if config_found else "not found; using defaults"
    baseline = load_baseline(Path(args.baseline), require_exists=True) if use_baseline and args.baseline else None
    options = ScanOptions(root=context.target, max_file_size=config.max_file_size, source=context.source, project_root=context.project_root)
    rules = _rules(config, args.rules_dir)
    scope_rel = None if context.relative_target == "." else context.relative_target
    if args.staged:
        ignore_texts = staged_ignore_file_texts(context.project_root, target_rel=scope_rel)
        ignore_spec = build_ignore_spec(
            context.project_root,
            list(config.excludes),
            ignore_file_texts=ignore_texts,
        )
        if isinstance(ignore_spec, LayeredIgnoreMatcher):
            ignore_texts = dict(ignore_spec.loaded_texts)
    else:
        ignore_texts, prebuilt_spec = load_worktree_ignores(
            context.project_root,
            config.excludes,
            target_rel=scope_rel,
        )
        if build_ignore_spec is _DEFAULT_BUILD_IGNORE_SPEC:
            ignore_spec = prebuilt_spec
        else:
            ignore_spec = build_ignore_spec(
                context.project_root,
                list(config.excludes),
                ignore_file_texts=ignore_texts,
            )
    args._scan_config = config
    args._scan_config_source = config_source
    args._scan_config_display_path = config_display_path
    args._scan_config_state = config_state
    args._scan_ignore_texts = ignore_texts
    git_root = context.project_root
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
    context: ScanContext = args._scan_context
    config_path = context.config_path
    always_protected_paths: list[Path] = []
    if context.target.is_file():
        always_protected_paths.append(context.target)
    always_protected_paths.extend(
        (
            config_path,
            context.project_root / ".promptrecon.toml",
            context.project_root / ".promptrecon.baseline.json",
            context.project_root / ".promptignore",
            context.project_root / ".gitignore",
        )
    )
    if args.baseline:
        always_protected_paths.append(Path(args.baseline))
    protected_paths = [context.project_root / path for path in result.scanned_paths]
    protected_paths.extend(context.project_root / finding.path for finding in result.findings)
    protected_roots = tuple(
        path for path in {context.target, context.project_root} if path.is_dir()
    )

    if args.min_severity:
        min_severity = Severity(args.min_severity)
        result.findings = [finding for finding in result.findings if finding.severity.rank >= min_severity.rank]

    fmt = args.format
    output = args.output
    legacy_flags = [
        (legacy, legacy_format)
        for legacy, legacy_format in ((args.jsonl, "jsonl"), (args.csv, "csv"), (args.md, "markdown"))
        if legacy
    ]
    if len(legacy_flags) > 1:
        raise ValueError("multiple legacy output flags cannot be combined")
    if legacy_flags:
        if args.format != "console" or args.output:
            raise ValueError("legacy output flags cannot be combined with --format/--output")
        output, fmt = legacy_flags[0]
    if args.verbose:
        _print_scan_diagnostics(args, result, rules)
    render_report(
        result,
        fmt,
        output,
        rules=rules,
        quiet=args.quiet,
        protected_paths=protected_paths,
        always_protected_paths=always_protected_paths,
        protected_roots=protected_roots,
    )
    if result.errors:
        return 2
    if args.fail_on:
        fail_severity = Severity(args.fail_on)
        return int(any(finding.severity.rank >= fail_severity.rank for finding in result.findings))
    return 1 if result.findings else 0


def _print_scan_diagnostics(args: argparse.Namespace, result: ScanResult, rules: tuple[Rule, ...]) -> None:
    target = Path(args.directory or args.path or ".")
    context: ScanContext = args._scan_context
    config_path = context.config_path
    if args.staged:
        mode = "staged"
    elif args.history:
        mode = f"history ({args.ref})"
    else:
        mode = "worktree"

    baseline_path = Path(args.baseline) if args.baseline else None
    baseline = load_baseline(baseline_path, require_exists=True) if baseline_path else None
    config_source = getattr(args, "_scan_config_source", "Built-in defaults")
    config_display_path = getattr(args, "_scan_config_display_path", str(config_path))
    config_state = getattr(args, "_scan_config_state", "not found; using defaults")
    baseline_state = f"{baseline_path} ({len(baseline.entries) if baseline else 0} entries)" if baseline_path else "not configured (0 entries)"
    print(f"Target: {target}", file=sys.stderr)
    print(f"Mode: {mode}", file=sys.stderr)
    print(f"Config source: {config_source}", file=sys.stderr)
    print(f"Config: {config_display_path} ({config_state})", file=sys.stderr)
    print(f"Active rules: {len(rules)}", file=sys.stderr)
    print(f"Baseline: {baseline_state}", file=sys.stderr)
    print(
        "Stats: "
        f"scanned={result.scanned_files}, skipped={result.skipped_files}, "
        f"suppressed={result.suppressed_findings}, findings={len(result.findings)}, errors={len(result.errors)}",
        file=sys.stderr,
    )


def cmd_init(args: argparse.Namespace) -> int:
    requested_path = Path(args.path)
    target = requested_path if str(args.path).endswith(".toml") else requested_path / ".promptrecon.toml"
    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise ValueError(f"refusing to write unsafe config target: {target}")
        if not args.force:
            raise FileExistsError(f"{target} already exists; use --force to replace it")

    starter = """# Prompt-Recon configuration.
# See the Prompt-Recon documentation for scan and rule options.

[scan]
# Paths and patterns to exclude from scanning.
exclude = []
# Rule IDs to disable, including built-in and custom rules.
disable_rules = []
# Maximum file size in bytes for a file to be scanned.
max_file_size = 2097152

# Add a custom data-only rule by uncommenting and editing this example.
# [[rule]]
# id = "internal_token"
# description = "Internal service token"
# pattern = '\\bint_[A-Za-z0-9]{24,}\\b'
# severity = "high"
# confidence = 0.9
"""
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=target.parent, prefix=f".{target.name}.", delete=False
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(starter)
            handle.flush()
        if info is not None:
            os.chmod(temporary_path, stat.S_IMODE(info.st_mode))
        os.replace(temporary_path, target)
    except BaseException:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    print(f"Created {target}.")
    return 0


def _hook_target_state(path: Path) -> tuple[os.stat_result | None, str | None]:
    """Inspect a hook without following links and reject unsafe replacement targets."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    if stat.S_ISLNK(info.st_mode):
        return info, "symlink (including dangling symlinks)"
    if not stat.S_ISREG(info.st_mode):
        return info, "not a regular file"
    if info.st_nlink > 1:
        return info, "file has multiple hard links"
    return info, None


def _managed_hook_status(raw: bytes) -> str:
    """Return intact, modified, or third-party using exact historical templates."""
    marker = b"# Managed by Prompt-Recon"
    if marker not in raw:
        return "third-party"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "modified"
    if "\r" in text or not text.endswith("\n"):
        return "modified"
    lines = text.splitlines()
    if len(lines) == 5 and lines[0:2] == ["#!/bin/sh", "# Managed by Prompt-Recon"]:
        digest_line = lines[2]
        if digest_line.startswith("# Managed-SHA256: ") and len(digest_line) == 82:
            body = "\n".join((lines[0], lines[1], lines[3], lines[4])) + "\n"
            expected = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if digest_line == f"# Managed-SHA256: {expected}" and _valid_managed_commands(lines[3:]):
                return "intact"
    # Exact v1.1.0/v1.1.1 template; check argument parsing and prohibit chaining.
    if len(lines) == 4 and lines[:2] == ["#!/bin/sh", "# Managed by Prompt-Recon"]:
        if _valid_pythonpath_line(lines[2]) and _valid_exec_line(lines[3]):
            return "intact"
    # Exact v1.0.0 template. shlex parsing validates quoted arguments; no shell syntax.
    if len(lines) == 5 and lines[:2] == ["#!/bin/sh", "# Managed by Prompt-Recon"]:
        try:
            assignment = shlex.split(lines[2], posix=True)
            cd_args = shlex.split(lines[3], posix=True)
            exec_args = shlex.split(lines[4], posix=True)
        except ValueError:
            return "modified"
        if (
            len(assignment) == 2 and assignment[0] == "export"
            and assignment[1].startswith("PYTHONPATH=")
            and assignment[1].endswith(":$PYTHONPATH")
            and assignment[1].count(":$PYTHONPATH") == 1
            and len(cd_args) == 2 and cd_args[0] == "cd"
            and len(exec_args) == 4 and exec_args[0] == "exec"
            and exec_args[2:] == ["-m", "promptrecon.hooks.pre_commit"]
            and not any(token in text for token in (";", "&&", "||", "|", "`", "$(", ">", "<"))
        ):
            return "intact"
    return "modified"


def _hook_is_executable(hook: Path) -> bool:
    return True if os.name == "nt" else os.access(hook, os.X_OK)


def _valid_pythonpath_line(line: str) -> bool:
    prefix = "export PYTHONPATH="
    if not line.startswith(prefix):
        return False
    for suffix in ('"${PYTHONPATH:+:$PYTHONPATH}"', '"${PYTHONPATH:+;$PYTHONPATH}"'):
        if line.endswith(suffix):
            path_expr = line[len(prefix) : -len(suffix)]
            try:
                tokens = shlex.split(path_expr, posix=True)
            except ValueError:
                return False
            return len(tokens) == 1 and shlex.quote(tokens[0]) == path_expr
    return False


def _valid_exec_line(line: str) -> bool:
    try:
        args = shlex.split(line, posix=True)
    except ValueError:
        return False
    if len(args) != 4 or args[0] != "exec" or args[2:] != ["-m", "promptrecon.hooks.pre_commit"]:
        return False
    return line == f"exec {shlex.quote(args[1])} -m promptrecon.hooks.pre_commit"


def _valid_managed_commands(lines: list[str]) -> bool:
    return len(lines) == 2 and _valid_pythonpath_line(lines[0]) and _valid_exec_line(lines[1])


def cmd_doctor(args: argparse.Namespace) -> int:
    target = Path(args.path)
    context = None
    if target.exists() and (target.is_file() or target.is_dir()):
        context = resolve_scan_context(target, config_arg=args.config, baseline_arg=args.baseline)
    errors = 0
    print(
        f"[OK] Prompt-Recon {__version__} on Python "
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )
    if target.exists() and (target.is_file() or target.is_dir()):
        print(f"[OK] Target: {target} exists")
    elif target.exists():
        print(f"[ERROR] Target: {target} is not a regular file or directory")
        errors += 1
    else:
        print(f"[ERROR] Target: {target} does not exist")
        errors += 1

    config_root = context.project_root if context is not None else (target.parent if target.exists() and not target.is_dir() else target)
    config_path = context.config_path if context is not None else (Path(args.config) if args.config else config_root / ".promptrecon.toml")
    try:
        config = load_config(config_path, require_exists=bool(args.config))
    except (OSError, ValueError) as exc:
        print(f"[ERROR] Config {config_path}: {exc}")
        config = Config()
        errors += 1
    else:
        if config_path.is_file():
            print(f"[OK] Config {config_path}: valid")
        else:
            print(f"[OK] Config: using defaults (no file at {config_path})")

    doctor_scope = None if context is None or context.relative_target == "." else context.relative_target
    try:
        load_worktree_ignores(config_root, config.excludes, target_rel=doctor_scope, strict_walk=True)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] Ignore configuration: {exc}")
        errors += 1
    else:
        print("[OK] Ignore configuration: valid")

    baseline_path = context.baseline_path if context is not None else (Path(args.baseline) if args.baseline else config_root / ".promptrecon.baseline.json")
    try:
        baseline = load_baseline(baseline_path)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] Baseline {baseline_path}: {exc}")
        errors += 1
    else:
        if baseline_path.exists():
            print(f"[OK] Baseline {baseline_path}: {len(baseline.entries)} entries")
        elif args.baseline:
            print(f"[ERROR] Baseline {baseline_path}: explicitly configured file does not exist")
            errors += 1
        else:
            print(f"[OK] Baseline: not configured ({baseline_path} does not exist)")

    builtins = builtin_rules()
    all_rules = (*builtins, *config.rules)
    known_ids = {rule.id for rule in builtins} | {rule.id for rule in config.rules}
    unknown_disabled = sorted(config.disabled_rules - known_ids)
    if unknown_disabled:
        print(f"[WARN] Unknown disabled rule(s): {', '.join(unknown_disabled)}")
    disabled_count = sum(rule.id in config.disabled_rules for rule in all_rules)
    active_count = len(all_rules) - disabled_count
    print(
        f"[OK] Rules: built-in={len(builtins)}, custom={len(config.rules)}, "
        f"disabled={disabled_count}, active={active_count}"
    )

    git_executable = shutil.which("git")
    if git_executable is None:
        print("[WARN] Git: executable not found")
        repository_root: Path | None = None
    else:
        print(f"[OK] Git: executable found at {git_executable}")
        repository_root = None
        if target.exists():
            git_target = target if target.is_dir() else target.parent
            try:
                repository_root = repo_root(git_target)
            except GitError:
                print("[WARN] Git repository: target is not inside a Git repository")
            else:
                print(f"[OK] Git repository: {repository_root}")
        else:
            print("[WARN] Git repository: target does not exist; cannot locate repository")

    if repository_root is None:
        if git_executable is None:
            print("[WARN] Pre-commit hook: cannot check without Git")
        else:
            print("[WARN] Pre-commit hook: cannot check outside a Git repository")
    else:
        hook = pre_commit_hook_path(repository_root)
        hook_info, unsafe = _hook_target_state(hook)
        if unsafe:
            print(f"[WARN] Pre-commit hook: unsafe hook target ({unsafe}) ({hook})")
        elif hook_info is None:
            print(f"[WARN] Pre-commit hook: not installed ({hook})")
        else:
            try:
                hook_content = hook.read_bytes()
            except OSError as exc:
                print(f"[WARN] Pre-commit hook: cannot read {hook}: {exc}")
            else:
                status = _managed_hook_status(hook_content)
                if status == "intact":
                    if _hook_is_executable(hook):
                        print(f"[OK] Pre-commit hook: managed by Prompt-Recon ({hook})")
                    else:
                        print(
                            "[WARN] Pre-commit hook: installed but not executable; "
                            f"run 'promptrecon hook install' to fix ({hook})"
                        )
                elif status == "modified":
                    print(f"[WARN] Pre-commit hook: managed hook modification or integrity mismatch ({hook})")
                else:
                    print(f"[WARN] Pre-commit hook: third-party hook found ({hook})")
    return 2 if errors else 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    if args.config:
        config_path = Path(args.config)
    else:
        try:
            config_path = resolve_scan_context(Path(".")).config_path
        except (OSError, ValueError):
            config_path = Path(".promptrecon.toml")
    config = load_config(config_path, require_exists=bool(args.config))
    rules = [
        (rule, "builtin", rule.id not in config.disabled_rules)
        for rule in builtin_rules()
    ] + [
        (rule, "custom", rule.id not in config.disabled_rules)
        for rule in config.rules
    ]
    if args.format == "json":
        payload = [
            {
                "id": rule.id,
                "severity": rule.severity.value,
                "confidence": rule.confidence,
                "source": source,
                "enabled": enabled,
                "description": rule.description,
            }
            for rule, source, enabled in rules
        ]
        print(json.dumps(payload, indent=2))
        return 0

    table = Table()
    for heading in ("ID", "Severity", "Confidence", "Source", "Status", "Description"):
        table.add_column(heading, overflow="fold" if heading == "Description" else "ellipsis")
    for rule, source, enabled in rules:
        table.add_row(
            Text(rule.id),
            Text(rule.severity.value),
            Text(f"{rule.confidence:g}"),
            Text(source),
            Text("enabled" if enabled else "disabled"),
            Text(rule.description),
        )
    Console(file=sys.stdout).print(table)
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    target = Path(getattr(args, "directory", None) or getattr(args, "path", None) or ".")
    staged = bool(getattr(args, "staged", False))
    history = bool(getattr(args, "history", False))
    context = resolve_scan_context(
        target,
        config_arg=getattr(args, "config", None),
        baseline_arg=getattr(args, "baseline", None),
        staged=staged,
        history=history,
        ref=getattr(args, "ref", None),
    )
    args._scan_context = context
    baseline_path = context.baseline_path
    current_scope = BaselineScope(context.source, context.relative_target, context.ref)
    partial_scope = not context.is_full_scope
    scope_label = context.scope_label
    if args.action in ("prune", "update", "create"):
        owner = baseline_owner_root(baseline_path)
        if owner is not None and owner != context.project_root:
            raise ValueError(
                f"baseline {args.action} is not allowed across different projects: "
                f"baseline belongs to {owner}, target project is {context.project_root}"
            )
    if args.action in ("update", "audit", "prune", "diff"):
        existing = load_baseline(baseline_path, require_exists=args.action in ("audit", "prune", "diff"))
    else:
        existing = None
    scope_mismatch = existing is not None and existing.scope is not None and (existing.scope.type, existing.scope.target, existing.scope.ref) != (current_scope.type, current_scope.target, current_scope.ref)
    if args.action == "prune" and (partial_scope or scope_mismatch):
        reason = f"partial scan scope ({scope_label})" if partial_scope else "baseline scope mismatch"
        raise ValueError(
            f"baseline prune is not allowed with a {reason}; "
            "run against the full target directory instead"
        )
    result = _scan(args, use_baseline=False)
    if result.errors:
        for error in result.errors:
            print(f"Prompt-Recon error: {error}", file=sys.stderr)
        return 2

    config = getattr(args, "_scan_config", None) or load_config(context.config_path)
    staged_texts = getattr(args, "_scan_ignore_texts", None)
    current_scope = BaselineScope(context.source, context.relative_target, context.ref)
    config_fingerprint = _config_fingerprint(config, context.project_root, staged_texts)
    config_mismatch = existing is not None and existing.config_fingerprint is not None and existing.config_fingerprint != config_fingerprint
    missing_config = existing is not None and existing.config_fingerprint is None
    unverified_scan = result.unverified_files > 0
    conservative = config_mismatch or missing_config or unverified_scan
    if args.action == "create":
        write_baseline(baseline_path, result.findings, force=args.force, scope=current_scope, config_fingerprint=config_fingerprint)
        print(f"Wrote {len({finding.fingerprint for finding in result.findings})} fingerprint(s) to {baseline_path}.")
        return 0

    assert existing is not None
    diff = compare_baseline(existing, result.findings)
    partial_or_mismatch = partial_scope or scope_mismatch
    if partial_or_mismatch:
        unverified_set: frozenset[str] = frozenset()
        verified_stale: frozenset[str] = frozenset()
    elif conservative:
        unverified_set = diff.stale
        verified_stale = frozenset()
    else:
        unverified_set = diff.stale & existing.unverified_entries
        verified_stale = diff.stale - existing.unverified_entries
    if args.action == "update":
        if partial_or_mismatch:
            entries = existing.entries | diff.added
            saved_scope = existing.scope
            saved_config_fingerprint = existing.config_fingerprint
            saved_unverified_entries = existing.unverified_entries | diff.added
            write_baseline_entries(
                baseline_path, entries, force=True, scope=saved_scope,
                config_fingerprint=saved_config_fingerprint, unverified_entries=saved_unverified_entries,
            )
            print(
                f"Updated baseline ({scope_label} scope): wrote {len(entries)} fingerprint(s); "
                f"retained={len(existing.entries)}, added={len(diff.added)}, "
                f"out_of_scope_preserved={len(diff.stale)}."
            )
            return 0

        entries = diff.active | diff.added | unverified_set
        saved_unverified_entries = (
            diff.stale & existing.unverified_entries
            if missing_config and not unverified_scan
            else unverified_set
        )
        write_baseline_entries(
            baseline_path, entries, force=True, scope=current_scope,
            config_fingerprint=config_fingerprint, unverified_entries=saved_unverified_entries,
        )
        if unverified_set or conservative:
            print(
                f"Updated baseline ({scope_label} scope): wrote {len(entries)} fingerprint(s); "
                f"retained={len(existing.entries)}, added={len(diff.added)}, "
                + (f"removed/stale={len(verified_stale)}, " if verified_stale else "")
                + f"unverified={len(unverified_set)}."
            )
        else:
            print(
                f"Updated baseline: wrote {len(entries)} fingerprint(s); "
                f"active/retained={len(diff.active)}, added={len(diff.added)}, "
                f"removed/stale={len(verified_stale)}."
            )
        return 0
    if args.action == "prune":
        if partial_or_mismatch or conservative or unverified_set:
            why = "baseline has no config_fingerprint; run baseline update first" if missing_config else "configuration changed or files could not be verified"
            raise ValueError(f"baseline prune is not allowed: {why}")
        write_baseline_entries(baseline_path, diff.active, force=True, scope=current_scope, config_fingerprint=config_fingerprint)
        print(
            f"Pruned {len(verified_stale)} stale fingerprint(s); "
            f"active/remaining={len(diff.active)}; "
            f"left {len(diff.added)} new fingerprint(s) unbaselined."
        )
        return 0
    if args.action == "audit":
        if partial_or_mismatch:
            print(
                f"Baseline contains {len(existing.entries)} fingerprint(s); "
                f"active={len(diff.active)}, out_of_scope={len(diff.stale)}, new={len(diff.added)}."
            )
        elif conservative or unverified_set:
            print(f"Baseline contains {len(existing.entries)} fingerprint(s); active={len(diff.active)}, " + (f"stale={len(verified_stale)}, " if verified_stale else "") + f"unverified={len(unverified_set)}, new={len(diff.added)} (conservative inference).")
        else:
            print(
                f"Baseline contains {len(existing.entries)} fingerprint(s); "
                f"active={len(diff.active)}, stale={len(diff.stale)}, new={len(diff.added)}."
            )
        return 1 if diff.added else 0

    if partial_or_mismatch:
        print(f"Baseline diff: active={len(diff.active)}, added={len(diff.added)}, out_of_scope={len(diff.stale)}.")
    elif conservative or unverified_set:
        print(
            f"Baseline diff: active={len(diff.active)}, added={len(diff.added)}, "
            + (f"stale={len(verified_stale)}, " if verified_stale else "")
            + f"unverified={len(unverified_set)} (conservative inference)."
        )
    else:
        print(f"Baseline diff: active={len(diff.active)}, added={len(diff.added)}, stale={len(verified_stale)}.")
    for fingerprint in sorted(diff.active):
        print(f"  = {fingerprint[:12]}")
    for fingerprint in sorted(diff.added):
        print(f"+ {fingerprint[:12]}")
    if partial_or_mismatch:
        for fingerprint in sorted(diff.stale):
            print(f"? {fingerprint[:12]}")
    elif conservative or unverified_set:
        for fingerprint in sorted(verified_stale):
            print(f"- {fingerprint[:12]}")
        for fingerprint in sorted(unverified_set):
            print(f"? {fingerprint[:12]}")
    else:
        for fingerprint in sorted(verified_stale):
            print(f"- {fingerprint[:12]}")
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    root = repo_root(Path.cwd())
    hook = pre_commit_hook_path(root)
    marker = "# Managed by Prompt-Recon"
    if args.action == "run":
        namespace = argparse.Namespace(directory=str(root), config=None, baseline=None, staged=True, history=False, ref="--all", rules_dir=None, format="console", output=None, jsonl=None, csv=None, md=None)
        result = _scan(namespace)
        if result.errors:
            for error in result.errors:
                print(f"Prompt-Recon error: {error}", file=sys.stderr)
            return 2
        for finding in result.findings:
            print(f"[BLOCKED] {finding.path}: {finding.rule_id}:{finding.line} {finding.redacted}")
        if result.findings:
            print(f"\nBlocked {len({item.path for item in result.findings})} file(s). Use --no-verify to bypass.")
            return 1
        return 0
    if args.action == "uninstall":
        info, unsafe = _hook_target_state(hook)
        if unsafe:
            raise ValueError(f"unsafe pre-commit hook target: {unsafe}")
        if info is not None:
            status = _managed_hook_status(hook.read_bytes())
            if status == "intact":
                hook.unlink()
                print(f"Removed {hook}")
                return 0
            if status == "modified":
                raise ValueError("managed pre-commit hook was modified or failed integrity verification; refusing to uninstall")
        raise ValueError("no Prompt-Recon managed hook is installed")
    info, unsafe = _hook_target_state(hook)
    if unsafe:
        raise ValueError(f"unsafe pre-commit hook target: {unsafe}")
    hook_status = _managed_hook_status(hook.read_bytes()) if info is not None else None
    if hook_status == "modified" and not args.force:
        raise ValueError("managed pre-commit hook was modified or failed integrity verification; use --force to replace it")
    if hook_status == "third-party" and not args.force:
        raise ValueError("an existing hook was not installed by Prompt-Recon; use --force only after backing it up")
    if info is not None and args.force and hook_status != "intact":
        backup = _backup_hook(hook, info)
        print(f"Backed up existing hook to {backup}")
    package_root = Path(__file__).resolve().parent.parent
    python_path_expr = f'{shlex.quote(str(package_root))}"${{PYTHONPATH:+{os.pathsep}$PYTHONPATH}}"'
    body_lines = (
        "#!/bin/sh",
        marker,
        f"export PYTHONPATH={python_path_expr}",
        f"exec {shlex.quote(sys.executable)} -m promptrecon.hooks.pre_commit",
    )
    body = "\n".join(body_lines) + "\n"
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    content = "\n".join((body_lines[0], body_lines[1], f"# Managed-SHA256: {digest}", *body_lines[2:])) + "\n"
    hook.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=hook.parent, prefix=f".{hook.name}.", delete=False) as handle:
            temporary_path = Path(handle.name)
            handle.write(content)
            handle.flush()
        os.chmod(temporary_path, 0o755)
        os.replace(temporary_path, hook)
    except BaseException:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    print(f"Installed {hook}")
    return 0


def _backup_hook(hook: Path, original_stat: os.stat_result) -> Path:
    data = hook.read_bytes()
    mode = stat.S_IMODE(original_stat.st_mode)
    index = 0
    while True:
        suffix = ".bak" if index == 0 else f".bak.{index}"
        candidate = hook.with_name(hook.name + suffix)
        try:
            descriptor = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
        except FileExistsError:
            index += 1
            continue
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
            os.chmod(candidate, mode)
        except BaseException:
            candidate.unlink(missing_ok=True)
            raise
        return candidate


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
    parser.add_argument("--version", action="version", version=f"promptrecon {__version__}")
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
    scan.add_argument("--min-severity", choices=("low", "medium", "high", "critical"))
    scan.add_argument("--fail-on", choices=("low", "medium", "high", "critical"))
    output_mode = scan.add_mutually_exclusive_group()
    output_mode.add_argument("--verbose", action="store_true")
    output_mode.add_argument("--quiet", action="store_true")
    baseline = sub.add_parser("baseline", help="create, update, audit, prune, or diff a baseline")
    baseline.add_argument("action", choices=("create", "update", "audit", "prune", "diff"))
    baseline.add_argument("path", nargs="?", default=".")
    baseline.add_argument("--baseline", default=None)
    baseline.add_argument("--force", action="store_true")
    baseline.add_argument("--config")
    baseline.add_argument("--rules-dir")
    mode = baseline.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--history", action="store_true")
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
    init = sub.add_parser("init", help="create a starter .promptrecon.toml")
    init.add_argument("path", nargs="?", default=".")
    init.add_argument("--force", action="store_true")
    doctor = sub.add_parser("doctor", help="check the Prompt-Recon setup")
    doctor.add_argument("path", nargs="?", default=".")
    doctor.add_argument("--config")
    doctor.add_argument("--baseline")
    rules = sub.add_parser("rules", help="inspect available scan rules")
    rule_sub = rules.add_subparsers(dest="rules_action", required=True)
    rules_list = rule_sub.add_parser("list", help="list built-in and custom rules")
    rules_list.add_argument("--config")
    rules_list.add_argument("--format", choices=("table", "json"), default="table")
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
        elif args.command == "init":
            code = cmd_init(args)
        elif args.command == "doctor":
            code = cmd_doctor(args)
        elif args.command == "rules":
            if args.rules_action != "list":
                raise ValueError(f"unsupported rules action: {args.rules_action}")
            code = cmd_rules_list(args)
        else:
            code = cmd_patch(args)
    except (ValueError, OSError, GitError) as exc:
        print(f"Prompt-Recon error: {exc}", file=sys.stderr)
        code = 2
    raise SystemExit(code)
