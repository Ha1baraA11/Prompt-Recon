"""Git-backed scanners. They read blobs directly and never checkout revisions."""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import IO

import pathspec

from .baseline import Baseline
from .core import build_finding, is_scannable_bytes, match_content, scan_content
from .models import Rule, ScanOptions, ScanResult


class GitError(RuntimeError):
    pass


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=root, capture_output=True)
    if result.returncode:
        raise GitError(result.stderr.decode("utf-8", errors="replace").strip() or "git command failed")
    return result.stdout


def _git_with_input(root: Path, input_data: bytes, *args: str) -> bytes:
    result = subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=root, input=input_data, capture_output=True)
    if result.returncode:
        raise GitError(result.stderr.decode("utf-8", errors="replace").strip() or "git command failed")
    return result.stdout


def _read_exact(stream: IO[bytes], size: int) -> bytes:
    """Read exactly one cat-file payload from its buffered output stream."""
    chunks = bytearray()
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise GitError("unexpected end of git cat-file output")
        chunks.extend(chunk)
        remaining -= len(chunk)
    return bytes(chunks)


def _stream_cat_file(
    root: Path,
    specs: Sequence[str],
    on_object: Callable[[int, str, str, int, bytes], None],
) -> None:
    """Read a batch of objects without buffering the batch or deadlocking pipes."""
    proc = subprocess.Popen(
        ["git", "-c", "core.fsmonitor=false", "cat-file", "--batch"],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdin_pipe = proc.stdin
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    assert stdin_pipe is not None
    assert stdout_pipe is not None
    assert stderr_pipe is not None

    writer_errors: list[OSError] = []
    stderr_chunks: list[bytes] = []

    def write_specs() -> None:
        try:
            for spec in specs:
                stdin_pipe.write(spec.encode("utf-8", errors="surrogateescape") + b"\n")
        except OSError as exc:
            writer_errors.append(exc)
        finally:
            try:
                stdin_pipe.close()
            except OSError as exc:
                writer_errors.append(exc)

    def drain_stderr() -> None:
        stderr_chunks.append(stderr_pipe.read())

    writer = threading.Thread(target=write_specs, name="promptrecon-cat-file-writer")
    stderr_reader = threading.Thread(target=drain_stderr, name="promptrecon-cat-file-stderr")
    writer.start()
    stderr_reader.start()

    try:
        for index in range(len(specs)):
            header = stdout_pipe.readline()
            if not header:
                raise GitError("unexpected end of git cat-file batch output")
            fields = header.rstrip(b"\n").decode("ascii", errors="replace").split()
            if len(fields) == 2 and fields[1] == "missing":
                raise GitError(f"git cat-file could not resolve {specs[index]}")
            if len(fields) != 3:
                raise GitError(f"unexpected git cat-file header: {header!r}")
            object_id, object_type, size_text = fields
            try:
                size = int(size_text)
            except ValueError as exc:
                raise GitError(f"invalid git cat-file object size: {size_text}") from exc
            if size < 0:
                raise GitError(f"invalid git cat-file object size: {size}")
            raw = _read_exact(stdout_pipe, size)
            if stdout_pipe.read(1) != b"\n":
                raise GitError("git cat-file object payload was not newline terminated")
            on_object(index, object_id, object_type, size, raw)

        writer.join()
        returncode = proc.wait()
        stderr_reader.join()
        stderr = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if returncode:
            raise GitError(stderr or f"git cat-file --batch failed with status {returncode}")
        if writer_errors:
            raise GitError(f"could not write git cat-file batch input: {writer_errors[0]}")
    except BaseException as exc:
        if proc.poll() is None:
            proc.kill()
        returncode = proc.wait()
        writer.join()
        stderr_reader.join()
        stderr = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if returncode and stderr:
            raise GitError(stderr) from exc
        raise
    finally:
        stdout_pipe.close()
        stderr_pipe.close()


def _record_object_path(
    object_paths: dict[str, list[str]],
    seen_pairs: set[tuple[str, str]],
    result: ScanResult,
    ignore_spec: pathspec.PathSpec,
    object_id: str,
    path: str,
) -> None:
    pair = (object_id, path)
    if pair in seen_pairs:
        return
    seen_pairs.add(pair)
    if ignore_spec.match_file(path):
        result.skipped_files += 1
        return
    paths = object_paths.setdefault(object_id, [])
    if path not in paths:
        paths.append(path)


def _add_tip_tree_paths(
    root: Path,
    ref: str,
    reachable_oids: set[str],
    object_paths: dict[str, list[str]],
    seen_pairs: set[tuple[str, str]],
    result: ScanResult,
    ignore_spec: pathspec.PathSpec,
) -> None:
    """Recover additional names for shared blobs in reachable tip trees.

    ``rev-list --objects`` emits each object only once, even when a blob appears
    under multiple names. Tip trees expose all simultaneously reachable paths.
    """
    if ref == "--all":
        refs = _git(root, "for-each-ref", "--format=%(refname)").decode().splitlines()
    else:
        refs = [ref]

    for tree_ref in refs:
        try:
            listing = _git(root, "ls-tree", "-r", "-z", "--full-tree", tree_ref)
        except GitError:
            # A ref may point directly to a tag or blob rather than a tree-ish.
            continue
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            metadata, separator, encoded_path = entry.partition(b"\t")
            if not separator:
                continue
            fields = metadata.decode("ascii", errors="replace").split()
            if len(fields) != 3 or fields[1] != "blob":
                continue
            object_id = fields[2]
            if object_id not in reachable_oids:
                continue
            path = encoded_path.decode("utf-8", errors="surrogateescape")
            _record_object_path(object_paths, seen_pairs, result, ignore_spec, object_id, path)


def _find_object_history(root: Path, object_id: str, ref: str) -> tuple[str | None, dict[str, str]]:
    """Return the first relevant commit and each path's first blob introduction."""
    output = _git(
        root,
        "log",
        ref,
        "--reverse",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "-z",
        "--format=%x01%H",
        f"--find-object={object_id}",
    )
    first_commit: str | None = None
    current_commit: str | None = None
    path_commits: dict[str, str] = {}
    pending_metadata: list[bytes] = []

    # With -z, raw metadata and paths are separate NUL fields. Commit format
    # records remain newline-delimited, so recognize their explicit sentinel
    # wherever it appears in a field (Git may prefix it with a newline).
    for field in output.split(b"\0"):
        sentinel = field.rfind(b"\x01")
        if sentinel >= 0:
            sha = field[sentinel + 1 :].strip().decode("ascii", errors="replace")
            if sha and all(char in "0123456789abcdefABCDEF" for char in sha):
                current_commit = sha
                if first_commit is None:
                    first_commit = sha
            field = field[:sentinel]

        field = field.strip(b"\n")
        if field.startswith(b":"):
            pending_metadata = field.split()
            continue
        if pending_metadata:
            # :oldmode newmode oldoid newoid status path
            if len(pending_metadata) >= 5 and current_commit is not None:
                new_oid = pending_metadata[3].decode("ascii", errors="replace")
                if new_oid == object_id:
                    path = field.decode("utf-8", errors="surrogateescape")
                    path_commits.setdefault(path, current_commit)
            pending_metadata = []

    return first_commit, path_commits


def pre_commit_hook_path(root: Path) -> Path:
    """Resolve Git's configured pre-commit hook path, including worktrees."""
    top = repo_root(root)
    raw = _git(top, "rev-parse", "--git-path", "hooks/pre-commit").decode(
        "utf-8", errors="surrogateescape"
    ).strip()
    path = Path(raw)
    return path if path.is_absolute() else top / path


def repo_root(root: Path) -> Path:
    return Path(_git(root, "rev-parse", "--show-toplevel").decode().strip())


def scan_staged(
    root: Path,
    options: ScanOptions,
    rules: tuple[Rule, ...],
    ignore_spec: pathspec.PathSpec,
    baseline: Baseline | None = None,
) -> ScanResult:
    root = repo_root(root)
    result = ScanResult()
    paths: list[str] = []
    for encoded_path in _git(
        root,
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
    ).split(b"\0"):
        if not encoded_path:
            continue
        path = encoded_path.decode("utf-8", errors="surrogateescape")
        if ignore_spec.match_file(path):
            result.skipped_files += 1
            continue
        paths.append(path)

    if not paths:
        return result

    specs = [f":{path}" for path in paths]
    metadata = _git_with_input(
        root,
        b"".join(spec.encode("utf-8", errors="surrogateescape") + b"\n" for spec in specs),
        "cat-file",
        "--batch-check=%(objecttype) %(objectsize)",
    ).splitlines()
    eligible_specs: list[str] = []
    eligible_paths: list[str] = []
    for index, path in enumerate(paths):
        if index >= len(metadata):
            result.skipped_files += 1
            continue
        fields = metadata[index].decode("ascii", errors="replace").split()
        if len(fields) != 2:
            result.skipped_files += 1
            continue
        object_type, size_text = fields
        if object_type != "blob":
            result.skipped_files += 1
            continue
        try:
            object_size = int(size_text)
        except ValueError:
            result.skipped_files += 1
            continue
        if object_size > options.max_file_size:
            result.skipped_files += 1
            continue
        eligible_specs.append(specs[index])
        eligible_paths.append(path)

    def scan_staged_blob(index: int, _object_id: str, object_type: str, _size: int, raw: bytes) -> None:
        path = eligible_paths[index]
        if path not in result.scanned_paths:
            result.scanned_paths.append(path)
        if object_type != "blob" or not is_scannable_bytes(raw, options.max_file_size):
            result.skipped_files += 1
            return
        result.scanned_files += 1
        for finding in scan_content(raw, rules, path, source="staged"):
            if baseline and baseline.contains(finding):
                result.suppressed_findings += 1
            else:
                result.findings.append(finding)

    if eligible_specs:
        _stream_cat_file(root, eligible_specs, scan_staged_blob)
    return result


def scan_history(
    root: Path,
    options: ScanOptions,
    rules: tuple[Rule, ...],
    ignore_spec: pathspec.PathSpec,
    baseline: Baseline | None = None,
    ref: str = "--all",
) -> ScanResult:
    """Scan reachable blobs and resolve introducing commits only for hits."""
    root = repo_root(root)
    result = ScanResult()
    object_paths: dict[str, list[str]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    reachable_oids: set[str] = set()

    for rev_list_line in _git(root, "rev-list", "--objects", ref).decode(
        "utf-8", errors="surrogateescape"
    ).splitlines():
        try:
            object_id, path = rev_list_line.split(" ", 1)
        except ValueError:
            continue
        if not path:
            continue
        reachable_oids.add(object_id)
        _record_object_path(object_paths, seen_pairs, result, ignore_spec, object_id, path)

    if reachable_oids:
        _add_tip_tree_paths(root, ref, reachable_oids, object_paths, seen_pairs, result, ignore_spec)
    if not object_paths:
        return result

    object_ids = list(object_paths)
    metadata = _git_with_input(
        root,
        b"".join(object_id.encode("ascii") + b"\n" for object_id in object_ids),
        "cat-file",
        "--batch-check=%(objectname) %(objecttype) %(objectsize)",
    ).splitlines()
    eligible_oids: list[str] = []
    for row in metadata:
        fields = row.decode("ascii", errors="replace").split()
        if len(fields) != 3:
            continue
        object_id, object_type, size_text = fields
        if object_type != "blob":
            continue
        try:
            object_size = int(size_text)
        except ValueError:
            continue
        if object_size > options.max_file_size:
            result.skipped_files += len(object_paths.get(object_id, ()))
            continue
        if object_id in object_paths:
            eligible_oids.append(object_id)

    def scan_history_blob(_index: int, object_id: str, object_type: str, _size: int, raw: bytes) -> None:
        paths = object_paths.get(object_id)
        if not paths:
            raise GitError(f"git cat-file returned an unknown object: {object_id}")
        if object_type != "blob":
            return
        if not is_scannable_bytes(raw, options.max_file_size):
            result.skipped_files += len(paths)
            return
        result.scanned_files += 1
        for path in paths:
            if path not in result.scanned_paths:
                result.scanned_paths.append(path)
        matches = match_content(raw, rules)
        if not matches:
            return
        first_commit, path_commits = _find_object_history(root, object_id, ref)
        all_paths = list(paths)
        for path in path_commits:
            if path not in all_paths and not ignore_spec.match_file(path):
                all_paths.append(path)
        for path in all_paths:
            if path not in result.scanned_paths:
                result.scanned_paths.append(path)
        for path in all_paths:
            commit = path_commits.get(path, first_commit)
            for match in matches:
                finding = build_finding(match, path, source="history", commit=commit)
                if baseline and baseline.contains(finding):
                    result.suppressed_findings += 1
                else:
                    result.findings.append(finding)

    if eligible_oids:
        _stream_cat_file(root, eligible_oids, scan_history_blob)
    return result
