"""Built-in offline rules. Patterns deliberately avoid network verification."""

from __future__ import annotations

from ..models import Rule
from .loader import load_builtin_rules


def builtin_rules() -> tuple[Rule, ...]:
    """Return built-in rules loaded from the bundled TOML catalogs."""
    return load_builtin_rules()
