"""Versioned, non-plaintext baseline support."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

BASELINE_VERSION = 1


@dataclass(frozen=True)
class Baseline:
    entries: frozenset[str]

    def contains(self, finding: Finding) -> bool:
        return finding.fingerprint in self.entries


@dataclass(frozen=True)
class BaselineDiff:
    active: frozenset[str]
    stale: frozenset[str]
    added: frozenset[str]


def compare_baseline(baseline: Baseline, findings: Iterable[Finding]) -> BaselineDiff:
    current = frozenset(finding.fingerprint for finding in findings)
    return BaselineDiff(
        active=baseline.entries & current,
        stale=baseline.entries - current,
        added=current - baseline.entries,
    )


def load_baseline(path: Path | None, *, require_exists: bool = False) -> Baseline:
    if path is None or not path.exists():
        if require_exists:
            raise ValueError(f"baseline does not exist: {path}")
        return Baseline(frozenset())
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid baseline {path}: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("version") != BASELINE_VERSION or not isinstance(payload.get("entries"), list):
        raise ValueError(f"unsupported baseline format: {path}")
    entries = payload["entries"]
    if not all(isinstance(entry, str) and len(entry) == 64 for entry in entries):
        raise ValueError(f"invalid baseline fingerprints: {path}")
    return Baseline(frozenset(entries))


def write_baseline_entries(path: Path, entries: Iterable[str], *, force: bool = False) -> None:
    if path.exists() and not force:
        raise FileExistsError(f"baseline already exists: {path}; use --force to replace it")
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_mode = path.stat().st_mode if path.exists() else None
    payload = {
        "version": BASELINE_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "entries": sorted(set(entries)),
    }
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temporary_path = Path(handle.name)
            handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            handle.flush()
        if existing_mode is not None:
            os.chmod(temporary_path, existing_mode)
        os.replace(temporary_path, path)
    except BaseException:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def write_baseline(path: Path, findings: Iterable[Finding], *, force: bool = False) -> None:
    write_baseline_entries(path, (finding.fingerprint for finding in findings), force=force)
