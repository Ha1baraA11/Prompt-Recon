"""TOML configuration and data-only custom rules."""

from __future__ import annotations

import importlib
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10
    tomllib = importlib.import_module("tomli")

from .fileio import read_regular_file_bytes
from .models import Rule, Severity

MAX_CONFIG_FILE_SIZE = min(1024 * 1024 * 1024, sys.maxsize - 1)


@dataclass(frozen=True)
class Config:
    excludes: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    rules: tuple[Rule, ...] = ()
    max_file_size: int = 2 * 1024 * 1024


_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def parse_rule_table(
    raw_rule: dict[str, object],
    *,
    default_severity: str | None = "medium",
    default_confidence: float = 0.8,
) -> Rule:
    """Parse and strictly validate one TOML rule table."""
    rule_id = raw_rule.get("id")
    description = raw_rule.get("description")
    pattern = raw_rule.get("pattern")
    if not isinstance(rule_id, str) or not rule_id or _RULE_ID.fullmatch(rule_id) is None:
        raise ValueError("id must be a non-empty string matching [A-Za-z0-9][A-Za-z0-9_.-]*")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description must be a non-empty string")
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    try:
        compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    except re.error as exc:
        raise ValueError(f"invalid pattern for {rule_id}: {exc}") from exc
    if compiled.search("") is not None:
        raise ValueError(f"pattern for {rule_id} must not match an empty string")

    raw_severity = raw_rule.get("severity", default_severity)
    if raw_severity is None:
        raise ValueError("severity is required")
    try:
        severity = Severity(raw_severity)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid severity for {rule_id}: {raw_severity!r}") from exc

    raw_confidence = raw_rule.get("confidence", default_confidence)
    if isinstance(raw_confidence, bool) or not isinstance(raw_confidence, (int, float)):
        raise ValueError("confidence must be a finite number between 0.0 and 1.0")
    confidence = float(raw_confidence)
    if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be a finite number between 0.0 and 1.0")

    secret_group = raw_rule.get("secret_group")
    if secret_group is not None and (
        isinstance(secret_group, bool)
        or not isinstance(secret_group, int)
        or not 0 <= secret_group <= compiled.groups
    ):
        raise ValueError(f"secret_group must be an integer from 0 to {compiled.groups} for {rule_id}")
    return Rule(rule_id, description, pattern, severity, confidence, secret_group)


def load_config(path: Path | None, *, require_exists: bool = False) -> Config:
    if path is None:
        if require_exists:
            raise ValueError(f"config does not exist: {path}")
        return Config()
    try:
        return load_config_bytes(read_regular_file_bytes(path), str(path))
    except ValueError:
        if not path.exists() and not path.is_symlink():
            if require_exists:
                raise ValueError(f"config does not exist: {path}") from None
            return Config()
        raise
    except OSError as exc:
        raise ValueError(f"invalid config {path}: {exc}") from exc


def load_config_bytes(data: bytes, source: str = "<config>") -> Config:
    """Parse and validate TOML configuration bytes from any trusted source."""
    try:
        raw = tomllib.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"invalid config {source}: {exc}") from exc
    scan = raw.get("scan", {})
    if not isinstance(scan, dict):
        raise ValueError("[scan] must be a table")
    excludes = scan.get("exclude", [])
    disabled = scan.get("disable_rules", [])
    max_file_size = scan.get("max_file_size", 2 * 1024 * 1024)
    if not isinstance(excludes, list) or not all(isinstance(item, str) for item in excludes):
        raise ValueError("scan.exclude must be a list of strings")
    if not isinstance(disabled, list) or not all(isinstance(item, str) for item in disabled):
        raise ValueError("scan.disable_rules must be a list of strings")
    if isinstance(max_file_size, bool) or not isinstance(max_file_size, int) or max_file_size <= 0:
        raise ValueError("scan.max_file_size must be a positive integer")
    if max_file_size > MAX_CONFIG_FILE_SIZE:
        raise ValueError(f"scan.max_file_size must not exceed {MAX_CONFIG_FILE_SIZE}")
    raw_rules = raw.get("rule", [])
    if not isinstance(raw_rules, list):
        raise ValueError("[[rule]] must be a list of tables")
    rules: list[Rule] = []
    seen_ids: set[str] = set()
    if raw_rules:
        # Import lazily: the rules loader imports parse_rule_table from this module.
        from .rules.defaults import builtin_rules

        builtin_ids = {rule.id for rule in builtin_rules()}
    else:
        builtin_ids = set()
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, dict):
            raise ValueError("each [[rule]] must be a table")
        try:
            rule = parse_rule_table(raw_rule)
        except ValueError as exc:
            raise ValueError(f"invalid custom rule: {exc}") from exc
        if rule.id in seen_ids:
            raise ValueError(f"duplicate custom rule id: {rule.id}")
        if rule.id in builtin_ids:
            raise ValueError(f"custom rule id conflicts with built-in rule: {rule.id}")
        seen_ids.add(rule.id)
        rules.append(rule)
    return Config(tuple(excludes), frozenset(disabled), tuple(rules), max_file_size)
