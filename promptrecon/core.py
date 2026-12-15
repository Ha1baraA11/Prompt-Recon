"""The offline scanning engine shared by every Prompt-Recon entry point."""

from __future__ import annotations

import bisect
import functools
import hashlib
import math
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

import pathspec

from .baseline import Baseline
from .fileio import read_regular_file_bytes
from .models import Finding, Rule, ScanOptions, ScanResult

DEFAULT_IGNORES = (".git/", ".venv/", "venv/", "__pycache__/", "node_modules/", ".promptrecon.baseline.json", ".promptrecon.toml")
PLACEHOLDER_VALUES = {
    "changeme", "changeme123", "change_me", "example", "example_key", "placeholder", "your_token_here",
    "your-api-key", "your_api_key", "your_secret", "not-a-real-secret", "replace_me", "replace-me", "dummy",
    "sample_secret", "sample-token", "secret", "password", "none", "null", "true", "false", "yes", "no",
    "on", "off",
}
_PLACEHOLDER_MASK = re.compile(r"(?:\*{4,}|x{4,})\Z", re.IGNORECASE)
_PLACEHOLDER_TEMPLATE = re.compile(r"(?:\$\{[^}]*\}|\{\{.*\}\}|<[^>]*>)\Z", re.DOTALL)
_REFERENCE_VALUE = re.compile(r"(?:[a-z][a-z0-9+.-]*://|/|\.{1,2}[\\/]|~[\\/]|[A-Za-z]:[\\/])", re.IGNORECASE)
_FILE_PATH = re.compile(r"(?:^|[\\/])[^\\/]+\.(?:cfg|conf|crt|cer|db|env|ini|js|json|key|log|pem|p12|pfx|py|sh|sqlite|toml|ts|txt|xml|yaml|yml)\Z", re.IGNORECASE)
_ALLOW_LINE_RE = re.compile(r"(?<![A-Za-z0-9_-])promptrecon:\s*allow(?![A-Za-z0-9_-])", re.IGNORECASE)
_ALLOW_NEXT_LINE_RE = re.compile(r"(?<![A-Za-z0-9_-])promptrecon:\s*allow-next-line(?![A-Za-z0-9_-])", re.IGNORECASE)


@functools.lru_cache(maxsize=256)
def _compile_rule(pattern: str) -> re.Pattern[str]:
    """Compile a rule pattern once for repeated file scans."""
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


def _is_placeholder(secret: str) -> bool:
    """Return whether a detected value is a common placeholder or reference."""
    value = secret.strip()
    normalized = value.casefold()
    return (
        not value
        or normalized in PLACEHOLDER_VALUES
        or value.startswith("$")
        or _PLACEHOLDER_TEMPLATE.fullmatch(value) is not None
        or _PLACEHOLDER_MASK.fullmatch(value) is not None
        or _REFERENCE_VALUE.match(value) is not None
        or _FILE_PATH.search(value) is not None
    )


@dataclass(frozen=True)
class _Candidate:
    rule: Rule
    secret: str
    start: int
    end: int
    line: int
    tier: int
    severity_rank: int


@dataclass(frozen=True)
class ContentMatch:
    """A path-independent match produced by scanning one content blob."""

    rule: Rule
    line: int
    secret: str
    redacted: str
    start: int


def redact(secret: str) -> str:
    """Produce a stable safe representation without revealing the secret."""
    digest = hashlib.sha256(secret.encode("utf-8", "surrogateescape")).hexdigest()[:12]
    return f"[REDACTED len={len(secret)} sha256={digest}]"


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    material = "\0".join((rule_id, path, secret)).encode("utf-8", "surrogateescape")
    return hashlib.sha256(material).hexdigest()


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _has_allowlist(lines: list[str], line: int) -> bool:
    current = lines[line - 1] if line <= len(lines) else ""
    previous = lines[line - 2] if line > 1 else ""
    return _ALLOW_LINE_RE.search(current) is not None or _ALLOW_NEXT_LINE_RE.search(previous) is not None


def match_content(content: str | bytes, rules: Iterable[Rule]) -> list[ContentMatch]:
    """Find and filter secrets in content without binding them to a path."""
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    content = content.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = content.split("\n") if content else []
    line_starts = [0]
    line_starts.extend(index + 1 for index, char in enumerate(content) if char == "\n")
    candidates: list[_Candidate] = []
    severity_ranks = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    for rule in rules:
        expression = _compile_rule(rule.pattern)
        for match in expression.finditer(content):
            secret_span = match.span(rule.secret_group) if rule.secret_group is not None else match.span(0)
            start, end = secret_span
            secret = match.group(rule.secret_group) if rule.secret_group is not None else match.group(0)
            if secret is None or start == -1 or end <= start:
                continue
            line = bisect.bisect_right(line_starts, start)
            if rule.id == "high_entropy" and (_entropy(secret) < 4.2 or len(set(secret)) < 10):
                continue
            tier = 1 if rule.id == "high_entropy" else 2 if rule.id in {"generic_secret", "env_secret"} else 3
            if _has_allowlist(lines, line):
                continue
            if _is_placeholder(secret) and not (tier == 3 and rule.id in {"database_url", "slack_webhook", "discord_webhook"}):
                continue
            candidates.append(_Candidate(
                rule=rule, secret=secret, start=start, end=end, line=line, tier=tier,
                severity_rank=severity_ranks[rule.severity.value],
            ))

    candidates.sort(key=lambda candidate: (
        -candidate.tier, -candidate.severity_rank, -candidate.rule.confidence,
        -(candidate.end - candidate.start), candidate.rule.id, candidate.start, candidate.end,
    ))
    accepted: list[_Candidate] = []
    accepted_starts: list[int] = []
    accepted_ends: list[int] = []
    for candidate in candidates:
        index = bisect.bisect_right(accepted_starts, candidate.start)
        if (
            (index > 0 and accepted_ends[index - 1] > candidate.start)
            or (index < len(accepted_starts) and accepted_starts[index] < candidate.end)
        ):
            continue
        accepted.append(candidate)
        accepted_starts.insert(index, candidate.start)
        accepted_ends.insert(index, candidate.end)

    matches = [
        ContentMatch(candidate.rule, candidate.line, candidate.secret, redact(candidate.secret), candidate.start)
        for candidate in accepted
    ]
    matches.sort(key=lambda match: (match.line, match.start, match.rule.id))
    return matches


def build_finding(
    match: ContentMatch,
    path: str,
    *,
    source: str = "worktree",
    commit: str | None = None,
) -> Finding:
    """Bind a content match to a path and produce the public finding."""
    return Finding(
        rule_id=match.rule.id,
        path=path,
        line=match.line,
        severity=match.rule.severity,
        confidence=match.rule.confidence,
        redacted=match.redacted,
        fingerprint=fingerprint(match.rule.id, path, match.secret),
        source=source,
        commit=commit,
    )


def scan_content(content: str | bytes, rules: Iterable[Rule], path: str, *, source: str = "worktree", commit: str | None = None) -> list[Finding]:
    """Scan content without retaining raw secrets in returned findings."""
    return [build_finding(match, path, source=source, commit=commit) for match in match_content(content, rules)]


def is_scannable_bytes(raw: bytes, max_file_size: int) -> bool:
    return len(raw) <= max_file_size and b"\0" not in raw[:4096]


class IgnoreMatcher(Protocol):
    """Small interface shared by pathspec and layered ignore matching."""

    def match_file(self, file: str) -> bool: ...


def normalize_ignore_text(text: str) -> str:
    """Normalize Git ignore text without changing ordinary Unicode content."""
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


class LayeredIgnoreMatcher:
    """Evaluate project ignore files with Git's per-directory precedence."""

    def __init__(self, root_patterns: Iterable[str], texts: dict[str, str]):
        self.layers: dict[str, tuple[pathspec.PathSpec, ...]] = {"": (
            pathspec.GitIgnoreSpec.from_lines(root_patterns),
        )}
        directories = sorted({PurePosixPath(name).parent.as_posix() for name in texts if "/" in name})
        for directory in directories:
            layer_specs: list[pathspec.PathSpec] = []
            for filename in (".gitignore", ".promptignore"):
                text = texts.get(f"{directory}/{filename}")
                if text is not None:
                    layer_specs.append(pathspec.GitIgnoreSpec.from_lines(normalize_ignore_text(text).splitlines()))
            if layer_specs:
                self.layers[directory] = tuple(layer_specs)
        for filename in (".gitignore", ".promptignore"):
            text = texts.get(filename)
            if text is not None:
                self.layers[""] += (pathspec.GitIgnoreSpec.from_lines(normalize_ignore_text(text).splitlines()),)
        try:
            for specs in self.layers.values():
                for spec in specs:
                    spec.check_file("__promptrecon_ignore_validation__")
        except Exception as exc:
            raise ValueError(f"invalid ignore pattern: {exc}") from exc

    def _check(self, layer: str, path: str) -> bool | None:
        ignored: bool | None = None
        for spec in self.layers.get(layer, ()):
            try:
                result = spec.check_file(path)
            except Exception as exc:
                raise ValueError(f"invalid ignore pattern: {exc}") from exc
            if result.include is not None:
                ignored = result.include
        return ignored

    def match_file(self, file: str) -> bool:
        path = file.replace("\\", "/").lstrip("/")
        is_directory = path.endswith("/")
        parts = path.rstrip("/").split("/") if path.rstrip("/") else []
        # Git cannot re-include a descendant of an ignored parent directory.
        for index in range(1, len(parts)):
            ancestor = "/".join(parts[:index]) + "/"
            ignored: bool | None = None
            for layer in ("", *("/".join(parts[:depth]) for depth in range(1, index))):
                relative = ancestor if not layer else ancestor[len(layer) + 1:]
                result = self._check(layer, relative)
                if result is not None:
                    ignored = result
            if ignored:
                return True
        ignored = None
        layers = ("", *("/".join(parts[:depth]) for depth in range(1, len(parts))))
        for layer in layers:
            relative = path.rstrip("/") if not layer else path.rstrip("/")[len(layer) + 1:]
            result = self._check(layer, relative + ("/" if is_directory else ""))
            if result is not None:
                ignored = result
        return bool(ignored)


def build_ignore_spec(
    root: Path,
    patterns: Iterable[str],
    *,
    ignore_file_texts: dict[str, str] | None = None,
) -> IgnoreMatcher:
    combined = list(DEFAULT_IGNORES) + list(patterns)
    texts = ignore_file_texts if ignore_file_texts is not None else read_worktree_ignore_file_texts(root, patterns)
    try:
        normalized = {name: normalize_ignore_text(text) for name, text in texts.items()}
        return LayeredIgnoreMatcher(combined, normalized)
    except Exception as exc:
        raise ValueError(f"invalid ignore pattern: {exc}") from exc


def read_worktree_ignore_file_texts(root: Path, excludes: Iterable[str] = ()) -> dict[str, str]:
    """Read layered ignore files top-down, pruning ignored directories safely."""
    result: dict[str, str] = {}
    base_patterns = list(DEFAULT_IGNORES) + list(excludes)
    try:
        matcher = LayeredIgnoreMatcher(base_patterns, result)
    except Exception as exc:
        raise ValueError(f"invalid ignore pattern: {exc}") from exc

    def onerror(_exc: OSError) -> None:
        return

    for directory, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
        current = Path(directory)
        relative_dir = current.relative_to(root).as_posix()
        layer = "" if relative_dir == "." else relative_dir
        loaded_in_dir = False
        for filename in (".gitignore", ".promptignore"):
            if filename not in filenames:
                continue
            candidate = current / filename
            try:
                raw = read_regular_file_bytes(candidate)
            except (OSError, ValueError) as exc:
                raise ValueError(f"cannot read ignore file {candidate}: {exc}") from exc
            key = filename if not layer else f"{layer}/{filename}"
            result[key] = normalize_ignore_text(raw.decode("utf-8", errors="replace"))
            loaded_in_dir = True
        if loaded_in_dir:
            try:
                matcher = LayeredIgnoreMatcher(base_patterns, result)
            except Exception as exc:
                raise ValueError(f"invalid ignore pattern: {exc}") from exc
        dirnames[:] = [name for name in dirnames if not (current / name).is_symlink()
                       and not matcher.match_file(f"{layer}/{name}/" if layer else f"{name}/")]
    return result


def scan_worktree(options: ScanOptions, rules: Iterable[Rule], ignore_spec: IgnoreMatcher, baseline: Baseline | None = None) -> ScanResult:
    target = options.root
    if not target.exists():
        raise ValueError(f"scan target does not exist: {target}")

    root = target.resolve()
    base_root = (options.project_root or (root.parent if root.is_file() else root)).resolve()
    try:
        root.relative_to(base_root)
    except ValueError as exc:
        raise ValueError(f"scan target is outside project root: {target}") from exc
    result = ScanResult()
    scanned_paths: set[str] = set()

    def scan_path(file_path: Path, relative: str, *, explicit: bool = False) -> None:
        if relative not in scanned_paths:
            scanned_paths.add(relative)
            result.scanned_paths.append(relative)
        if not explicit and ignore_spec.match_file(relative):
            result.skipped_files += 1
            return
        try:
            file_stat = file_path.stat()
        except OSError as exc:
            result.errors.append(f"cannot read {relative}: {exc}")
            return
        if file_stat.st_size > options.max_file_size:
            result.skipped_files += 1
            try:
                descriptor = os.open(file_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                try:
                    head = os.read(descriptor, 4096)
                finally:
                    os.close(descriptor)
            except OSError as exc:
                result.errors.append(f"cannot read {relative}: {exc}")
                return
            if b"\0" not in head:
                result.unverified_files += 1
            return
        try:
            with file_path.open("rb") as handle:
                raw = handle.read(options.max_file_size + 1)
        except OSError as exc:
            result.errors.append(f"cannot read {relative}: {exc}")
            return
        if not is_scannable_bytes(raw, options.max_file_size):
            result.skipped_files += 1
            if len(raw) > options.max_file_size and b"\0" not in raw[:4096]:
                result.unverified_files += 1
            return
        result.scanned_files += 1
        for finding in scan_content(raw, rules, relative, source=options.source):
            if baseline and baseline.contains(finding):
                result.suppressed_findings += 1
            else:
                result.findings.append(finding)

    if root.is_file():
        # An explicitly requested file is scanned regardless of ignore rules.
        scan_path(root, root.relative_to(base_root).as_posix(), explicit=True)
        return result
    if not root.is_dir():
        raise ValueError(f"scan target is not a file or directory: {target}")

    def on_walk_error(exc: OSError) -> None:
        directory = exc.filename or str(root)
        result.errors.append(f"cannot read directory {directory}: {exc}")

    for directory, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=on_walk_error):
        current = Path(directory)
        dirnames[:] = [
            dirname
            for dirname in dirnames
            if not (current / dirname).is_symlink()
            and not ignore_spec.match_file((current / dirname).relative_to(base_root).as_posix() + "/")
        ]
        for filename in filenames:
            file_path = current / filename
            if file_path.is_symlink() or not file_path.is_file():
                continue
            relative = file_path.relative_to(base_root).as_posix()
            scan_path(file_path, relative)
    return result


# Compatibility adapters retained for callers from 0.x.
def load_ignore_patterns(ignorefile: str = ".promptignore") -> list[str]:
    path = Path(ignorefile)
    try:
        path.lstat()
    except FileNotFoundError:
        return list(DEFAULT_IGNORES)
    raw = read_regular_file_bytes(path)
    return list(DEFAULT_IGNORES) + normalize_ignore_text(raw.decode("utf-8", errors="replace")).splitlines()


def should_ignore(filepath: str, patterns: list[str]) -> bool:
    candidate = Path(filepath).as_posix()
    basename = Path(filepath).name
    if any(pattern.rstrip("/") == basename for pattern in patterns):
        return True
    spec = pathspec.GitIgnoreSpec.from_lines(patterns)
    return spec.match_file(candidate) or spec.match_file(candidate.lstrip("/"))


def scan_file(filepath: str, rules: object, display_root: str | None = None) -> list[dict[str, object]]:
    """Deprecated dict-returning adapter for 0.x integrations."""
    from .rules.defaults import builtin_rules
    path = Path(filepath)
    root = Path(display_root) if display_root else path.parent
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    active_rules = builtin_rules() if not isinstance(rules, tuple) else rules
    findings = scan_content(raw, active_rules, path.resolve().relative_to(root.resolve()).as_posix())
    return [finding.as_dict() for finding in findings]
