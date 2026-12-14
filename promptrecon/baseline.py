"""Versioned, non-plaintext baseline support."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding

BASELINE_VERSION = 2


@dataclass(frozen=True)
class BaselineScope:
    type: str
    target: str = "."
    ref: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.type, str) or self.type not in {"worktree", "staged", "history"}:
            raise ValueError("invalid baseline scope type")
        if (
            not self.target
            or self.target.startswith("/")
            or (len(self.target) >= 3 and self.target[1] == ":" and self.target[2] == "/")
            or "\\" in self.target
            or any(part == ".." for part in self.target.split("/"))
        ):
            raise ValueError("invalid baseline scope target")
        if self.ref is not None and not isinstance(self.ref, str):
            raise ValueError("invalid baseline scope ref")

    def to_dict(self) -> dict[str, str]:
        result = {"type": self.type, "target": self.target}
        if self.ref is not None:
            result["ref"] = self.ref
        return result

    @classmethod
    def from_dict(cls, value: object) -> BaselineScope:
        if not isinstance(value, dict) or set(value) - {"type", "target", "ref"}:
            raise ValueError("invalid baseline scope")
        scope_type = value.get("type")
        target = value.get("target")
        ref = value.get("ref")
        if not isinstance(scope_type, str) or scope_type not in {"worktree", "staged", "history"} or not isinstance(target, str):
            raise ValueError("invalid baseline scope")
        if ref is not None and not isinstance(ref, str):
            raise ValueError("invalid baseline scope ref")
        return cls(scope_type, target, ref)


@dataclass(frozen=True)
class Baseline:
    entries: frozenset[str]
    scope: BaselineScope | None = None
    version: int = BASELINE_VERSION
    config_fingerprint: str | None = None
    unverified_entries: frozenset[str] = frozenset()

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


def _baseline_io_error(path: Path, exc: Exception) -> ValueError:
    message = "permission denied" if isinstance(exc, PermissionError) else str(exc)
    return ValueError(f"invalid baseline {path}: {message}")


def load_baseline(path: Path | None, *, require_exists: bool = False) -> Baseline:
    if path is None:
        if require_exists:
            raise ValueError(f"baseline does not exist: {path}")
        return Baseline(frozenset())
    try:
        link_info = path.lstat()
    except FileNotFoundError:
        if require_exists:
            raise ValueError(f"baseline does not exist: {path}") from None
        return Baseline(frozenset())
    except OSError as exc:
        raise _baseline_io_error(path, exc) from exc
    if stat.S_ISLNK(link_info.st_mode):
        try:
            target_info = path.stat()
        except FileNotFoundError as exc:
            raise ValueError(f"invalid baseline {path}: dangling symlink") from exc
        except OSError as exc:
            raise _baseline_io_error(path, exc) from exc
    else:
        target_info = link_info
    if not stat.S_ISREG(target_info.st_mode):
        raise ValueError(f"invalid baseline {path}: not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _baseline_io_error(path, exc) from exc
    try:
        fd_info = os.fstat(fd)
        if not stat.S_ISREG(fd_info.st_mode):
            raise ValueError(f"invalid baseline {path}: not a regular file")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read()
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _baseline_io_error(path, exc) from exc
    finally:
        if fd >= 0:
            os.close(fd)
    version = payload.get("version") if isinstance(payload, dict) else None
    if (
        not isinstance(payload, dict)
        or isinstance(version, bool)
        or not isinstance(version, int)
        or version not in (1, BASELINE_VERSION)
        or not isinstance(payload.get("entries"), list)
    ):
        raise ValueError(f"unsupported baseline format: {path}")
    entries = payload["entries"]
    if not all(isinstance(entry, str) and re.fullmatch(r"[0-9a-f]{64}", entry) for entry in entries):
        raise ValueError(f"invalid baseline fingerprints: {path}")
    unverified_entries = payload.get("unverified_entries", []) if version == BASELINE_VERSION else []
    if (
        not isinstance(unverified_entries, list)
        or not all(isinstance(entry, str) and re.fullmatch(r"[0-9a-f]{64}", entry) for entry in unverified_entries)
        or not set(unverified_entries) <= set(entries)
    ):
        raise ValueError(f"invalid baseline unverified fingerprints: {path}")
    scope = None
    if payload["version"] == BASELINE_VERSION and "scope" in payload and payload["scope"] is not None:
        try:
            scope = BaselineScope.from_dict(payload["scope"])
        except ValueError as exc:
            raise ValueError(f"invalid baseline scope: {path}") from exc
    config_fingerprint = payload.get("config_fingerprint") if payload["version"] == BASELINE_VERSION else None
    if payload["version"] == BASELINE_VERSION and config_fingerprint is not None and (
        not isinstance(config_fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", config_fingerprint) is None
    ):
        raise ValueError(f"invalid baseline config fingerprint: {path}")
    return Baseline(
        frozenset(entries), scope=scope, version=version,
        config_fingerprint=config_fingerprint, unverified_entries=frozenset(unverified_entries),
    )


def write_baseline_entries(
    path: Path, entries: Iterable[str], *, force: bool = False, scope: BaselineScope | None = None,
    config_fingerprint: str | None = None,
    unverified_entries: Iterable[str] = (),
) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (
        not stat.S_ISREG(info.st_mode) or info.st_nlink > 1
    ):
        raise ValueError(f"refusing to write unsafe baseline target: {path}")
    if info is not None and not force:
        raise FileExistsError(f"baseline already exists: {path}; use --force to replace it")
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_mode = info.st_mode if info is not None else None
    entries_set = set(entries)
    unverified_set = set(unverified_entries)
    if not all(isinstance(entry, str) and re.fullmatch(r"[0-9a-f]{64}", entry) for entry in entries_set):
        raise ValueError("invalid baseline fingerprints")
    if not all(isinstance(entry, str) and re.fullmatch(r"[0-9a-f]{64}", entry) for entry in unverified_set) or not unverified_set <= entries_set:
        raise ValueError("invalid baseline unverified fingerprints")
    payload = {
        "version": BASELINE_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "entries": sorted(entries_set),
    }
    if unverified_set:
        payload["unverified_entries"] = sorted(unverified_set)
    if scope is not None:
        payload["scope"] = scope.to_dict()
    if config_fingerprint is not None:
        if re.fullmatch(r"[0-9a-f]{64}", config_fingerprint) is None:
            raise ValueError("invalid baseline config fingerprint")
        payload["config_fingerprint"] = config_fingerprint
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


def write_baseline(
    path: Path, findings: Iterable[Finding], *, force: bool = False, scope: BaselineScope | None = None,
    config_fingerprint: str | None = None,
    unverified_entries: Iterable[str] = (),
) -> None:
    write_baseline_entries(
        path, (finding.fingerprint for finding in findings), force=force, scope=scope,
        config_fingerprint=config_fingerprint, unverified_entries=unverified_entries,
    )
