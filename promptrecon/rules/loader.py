"""Load the bundled data-only built-in rule catalogs."""

from __future__ import annotations

import functools
import importlib
import importlib.resources
import sys
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10
    tomllib = importlib.import_module("tomli")

from ..config import parse_rule_table
from ..models import Rule


def _rules_from_catalog(resource: Any) -> tuple[Rule, ...]:
    try:
        catalog: dict[str, Any] = tomllib.loads(resource.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuntimeError(f"cannot load built-in rule catalog {resource.name}: {exc}") from exc

    raw_rules = catalog.get("rule", [])
    if not isinstance(raw_rules, list):
        raise RuntimeError(f"invalid built-in rule catalog {resource.name}: [[rule]] must be an array")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, dict):
            raise RuntimeError(f"invalid built-in rule in {resource.name}: expected a table")
        try:
            rule = parse_rule_table(raw_rule, default_severity=None, default_confidence=1.0)
        except ValueError as exc:
            raise RuntimeError(f"invalid built-in rule in {resource.name}: {exc}") from exc
        if rule.id in seen_ids:
            raise RuntimeError(f"invalid built-in rule catalog {resource.name}: duplicate rule id: {rule.id}")
        seen_ids.add(rule.id)
        rules.append(rule)
    return tuple(rules)


@functools.lru_cache(maxsize=1)
def load_builtin_rules() -> tuple[Rule, ...]:
    """Load provider rules followed by generic rules from packaged TOML files."""
    catalog_directory = importlib.resources.files("promptrecon.rules")
    providers = _rules_from_catalog(catalog_directory.joinpath("providers.toml"))
    generic = _rules_from_catalog(catalog_directory.joinpath("generic.toml"))
    ids = {rule.id for rule in providers}
    for rule in generic:
        if rule.id in ids:
            raise RuntimeError(f"invalid built-in rule catalogs: duplicate rule id: {rule.id}")
        ids.add(rule.id)
    return providers + generic
