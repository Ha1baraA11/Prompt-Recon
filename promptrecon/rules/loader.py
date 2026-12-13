"""Load the bundled data-only built-in rule catalogs."""

from __future__ import annotations

import functools
import importlib
import importlib.resources
import re
import sys
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10
    tomllib = importlib.import_module("tomli")

from ..models import Rule, Severity


def _rules_from_catalog(resource: Any) -> tuple[Rule, ...]:
    try:
        catalog: dict[str, Any] = tomllib.loads(resource.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuntimeError(f"cannot load built-in rule catalog {resource.name}: {exc}") from exc

    raw_rules = catalog.get("rule", [])
    if not isinstance(raw_rules, list):
        raise RuntimeError(f"invalid built-in rule catalog {resource.name}: [[rule]] must be an array")

    rules: list[Rule] = []
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, dict):
            raise RuntimeError(f"invalid built-in rule in {resource.name}: expected a table")
        try:
            rule_id = raw_rule["id"]
            description = raw_rule["description"]
            pattern = raw_rule["pattern"]
            severity = Severity(raw_rule["severity"])
            confidence = float(raw_rule.get("confidence", 1.0))
            secret_group = raw_rule.get("secret_group")
            if not isinstance(rule_id, str) or not isinstance(description, str) or not isinstance(pattern, str):
                raise TypeError("id, description, and pattern must be strings")
            if secret_group is not None and (not isinstance(secret_group, int) or isinstance(secret_group, bool)):
                raise TypeError("secret_group must be an integer")
            re.compile(pattern, re.IGNORECASE | re.MULTILINE)
            rules.append(Rule(rule_id, description, pattern, severity, confidence, secret_group))
        except (KeyError, TypeError, ValueError, re.error) as exc:
            raise RuntimeError(f"invalid built-in rule in {resource.name}: {exc}") from exc
    return tuple(rules)


@functools.lru_cache(maxsize=1)
def load_builtin_rules() -> tuple[Rule, ...]:
    """Load provider rules followed by generic rules from packaged TOML files."""
    catalog_directory = importlib.resources.files("promptrecon.rules")
    providers = _rules_from_catalog(catalog_directory.joinpath("providers.toml"))
    generic = _rules_from_catalog(catalog_directory.joinpath("generic.toml"))
    return providers + generic
