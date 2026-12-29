"""Git-backed scanners. They read blobs directly and never checkout revisions."""

from __future__ import annotations

import os
import subprocess
import threading
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import IO

from .baseline import Baseline
from .core import IgnoreMatcher, build_finding, is_scannable_bytes, match_content, normalize_ignore_text, scan_content
from .models import Rule, ScanOptions, ScanResult


class GitError(RuntimeError):
    pass


def _resolve_target_scope(repo: Path, options: ScanOptions) -> tuple[str | None, bool]:
    resolved_repo = repo.resolve()
    lexical_target = Path(os.path.abspath(options.root))
    base = _lexical_git_base(lexical_target, resolved_repo)
    if base is None:
        raise ValueError(f"scan target is outside Git repository: {options.root}")
    if lexical_target == base:
        return None, False
    rel = lexical_target.relative_to(base).as_posix()
    return rel, False


def _safe_lexical_prefixes(lexical_target: Path) -> list[Path]:
    """Collect existing directory prefixes without crossing symlinks inside a Git repo."""
    prefixes = list(reversed((lexical_target, *lexical_target.parents)))
    in_git_repo = False
    safe_prefixes: list[Path] = []
    for prefix in prefixes:
        if prefix.is_symlink() and in_git_repo:
            break
        if not prefix.exists():
            break
        if prefix.is_dir():
            safe_prefixes.append(prefix)
            if (prefix / ".git").exists():
                in_git_repo = True
    return safe_prefixes


def _lexical_git_base(lexical_target: Path, resolved_repo: Path) -> Path | None:
    """Find the lexical spelling of a repository root without crossing its symlinks."""
    safe_prefixes = _safe_lexical_prefixes(lexical_target)
    return next((prefix for prefix in reversed(safe_prefixes) if prefix.resolve() == resolved_repo), None)


def resolve_lexical_git_target(lexical_target: Path) -> tuple[Path, Path]:
    """Resolve a lexical target to its Git root and safe lexical root prefix."""
    safe_prefixes = _safe_lexical_prefixes(lexical_target)
    if not safe_prefixes:
        raise GitError("cannot resolve Git root for scan target")
    root = repo_root(safe_prefixes[-1].resolve()).resolve()
    base = next((prefix for prefix in reversed(safe_prefixes) if prefix.resolve() == root), None)
    if base is None:
        raise GitError("scan target is outside Git repository")
    return root, base


def _validate_history_ref(root: Path, ref: str) -> str:
    if ref == "--all":
        return ref
    if not ref or ref.startswith("-"):
        raise ValueError(f"invalid history ref {ref}")
    try:
        return _git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    except GitError as exc:
        raise ValueError(f"invalid history ref {ref}: {exc}") from exc


def _path_in_scope(path: str, target_rel: str | None, target_is_file: bool) -> bool:
    if target_rel is None:
        return True
    if target_is_file:
        return path == target_rel
    return path == target_rel or path.startswith(f"{target_rel}/")


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", *args],
        cwd=root,
        capture_output=True,
    )
    if result.returncode:
        raise GitError(result.stderr.decode("utf-8", errors="replace").strip() or "git command failed")
    return result.stdout


def _git_with_input(root: Path, input_data: bytes, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", *args],
        cwd=root,
        input=input_data,
        capture_output=True,
    )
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
        ["git", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", "cat-file", "--batch"],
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
    non_ignored_paths: dict[str, list[str]],
    ignored_paths: dict[str, list[str]],
    seen_pairs: set[tuple[str, str]],
    ignore_spec: IgnoreMatcher,
    object_id: str,
    path: str,
    target_rel: str | None,
    target_is_file: bool,
) -> None:
    if not _path_in_scope(path, target_rel, target_is_file):
        return
    pair = (object_id, path)
    if pair in seen_pairs:
        return
    seen_pairs.add(pair)
    is_ignored = ignore_spec.match_file(path) and not target_is_file
    paths_by_oid = ignored_paths if is_ignored else non_ignored_paths
    paths = paths_by_oid.setdefault(object_id, [])
    if path not in paths:
        paths.append(path)


def _add_tip_tree_paths(
    root: Path,
    ref: str,
    reachable_oids: set[str],
    non_ignored_paths: dict[str, list[str]],
    ignored_paths: dict[str, list[str]],
    seen_pairs: set[tuple[str, str]],
    ignore_spec: IgnoreMatcher,
    target_rel: str | None,
    target_is_file: bool,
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
            resolved_tree = _git(root, "rev-parse", "--verify", "--end-of-options", f"{tree_ref}^{{tree}}").decode().strip()
            listing = _git(root, "ls-tree", "-r", "-z", "--full-tree", resolved_tree, "--")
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
            _record_object_path(
                non_ignored_paths, ignored_paths, seen_pairs, ignore_spec, object_id, path,
                target_rel, target_is_file,
            )


def _find_object_history(root: Path, object_id: str, ref: str) -> tuple[str | None, dict[str, str]]:
    """Return the first relevant commit and each path's first blob introduction."""
    output = _git(
        root,
        "log",
        ref,
        "--topo-order",
        "--reverse",
        "-m",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "-z",
        "--format=%x01%H",
        f"--find-object={object_id}",
        "--",
    )
    first_commit: str | None = None
    current_commit: str | None = None
    path_commits: dict[str, str] = {}
    pending_metadata: list[bytes] = []

    # With -z, raw metadata and paths are separate NUL fields. Commit format
    # records remain newline-delimited, so recognize their explicit sentinel
    # wherever it appears in a field (Git may prefix it with a newline).
    for field in output.split(b"\0"):
        if pending_metadata:
            # The path immediately following raw metadata is NUL-delimited and
            # must be consumed byte-for-byte, including leading/trailing LF.
            if len(pending_metadata) >= 5 and current_commit is not None:
                new_oid = pending_metadata[3].decode("ascii", errors="replace")
                if new_oid == object_id:
                    if first_commit is None:
                        first_commit = current_commit
                    path = field.decode("utf-8", errors="surrogateescape")
                    path_commits.setdefault(path, current_commit)
            pending_metadata = []
            continue
        sentinel = field.rfind(b"\x01")
        if sentinel >= 0:
            sha = field[sentinel + 1 :].strip().decode("ascii", errors="replace")
            if sha and all(char in "0123456789abcdefABCDEF" for char in sha):
                current_commit = sha
            field = field[:sentinel]

        field = field.strip(b"\n")
        if field.startswith(b":"):
            pending_metadata = field.split()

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


def read_staged_blob(root: Path, path: str) -> bytes | None:
    """Read a regular blob at a path from the current Git index."""
    listing = _git(root, "ls-files", "--stage", "-z", "--", path)
    object_id: bytes | None = None
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, separator, encoded_path = entry.partition(b"\t")
        fields = header.split()
        if not separator or encoded_path.decode("utf-8", errors="surrogateescape") != path:
            continue
        if len(fields) == 3 and fields[0] in (b"100644", b"100755") and fields[2] == b"0":
            object_id = fields[1]
            break
    if object_id is None:
        return None
    return _git(root, "cat-file", "blob", object_id.decode("ascii"))


def _ignore_path_in_scope(name: str, target_rel: str | None) -> bool:
    if not target_rel or target_rel == ".":
        return True
    scope = target_rel.replace("\\", "/").strip("/")
    if not scope or scope == ".":
        return True
    parent = PurePosixPath(name).parent.as_posix()
    layer = "" if parent == "." else parent
    return (
        layer == ""
        or scope == layer
        or scope.startswith(f"{layer}/")
        or layer.startswith(f"{scope}/")
    )


def staged_ignore_file_texts(root: Path, *, target_rel: str | None = None) -> dict[str, str]:
    """Read in-scope ignore files from the index, omitting files absent from it."""
    listing = _git(root, "ls-files", "--stage", "-z")
    staged: list[tuple[str, str]] = []
    object_ids: list[str] = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, separator, encoded_path = entry.partition(b"\t")
        fields = header.split()
        name = encoded_path.decode("utf-8", errors="surrogateescape")
        if (
            separator
            and len(fields) == 3
            and fields[0] in (b"100644", b"100755")
            and fields[2] == b"0"
            and PurePosixPath(name).name in (".gitignore", ".promptignore")
            and _ignore_path_in_scope(name, target_rel)
        ):
            oid = fields[1].decode("ascii")
            staged.append((name, oid))
            object_ids.append(oid)
    blobs = _batch_read_blobs(root, object_ids)
    return {name: normalize_ignore_text(blobs[oid].decode("utf-8", errors="replace")) for name, oid in staged}


def _batch_read_blobs(root: Path, object_ids: Sequence[str]) -> dict[str, bytes]:
    """Read requested blob objects with one git cat-file --batch process."""
    blobs: dict[str, bytes] = {}
    if object_ids:
        def collect(_index: int, oid: str, kind: str, _size: int, raw: bytes) -> None:
            if kind == "blob":
                blobs[oid] = raw
        _stream_cat_file(root, object_ids, collect)
    return blobs


def _is_binary_blob(root: Path, object_id: str) -> bool:
    """Inspect only the leading 4 KiB of an oversized blob for NUL bytes."""
    proc = subprocess.Popen(
        ["git", "-c", "core.fsmonitor=false", "cat-file", "blob", object_id],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    stdout = proc.stdout
    assert stdout is not None
    try:
        head = stdout.read(4096)
    except OSError:
        head = b""
    finally:
        stdout.close()
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return b"\0" in head


def _staged_target_is_file(root: Path, target_rel: str | None) -> bool:
    if target_rel is None:
        return False
    listing = _git(root, "ls-files", "--stage", "-z", "--", target_rel)
    return any(
        entry.partition(b"\t")[2].decode("utf-8", errors="surrogateescape") == target_rel
        for entry in listing.split(b"\0") if entry
    )


def _validate_staged_target(root: Path, options: ScanOptions, target_rel: str | None) -> bool:
    target = options.root
    if target_rel is None:
        return False
    exact_file = _staged_target_is_file(root, target_rel)
    if exact_file:
        return True
    prefix = target_rel.rstrip("/") + "/"
    listing = _git(root, "ls-files", "-z", "--", target_rel)
    if any(
        path.decode("utf-8", errors="surrogateescape").startswith(prefix)
        for path in listing.split(b"\0") if path
    ):
        return False
    # Empty, ordinary worktree directories have no index entries but have
    # historically been accepted as an empty staged scope. Ignore symlinks.
    if target.is_dir() and not target.is_symlink():
        return False
    raise ValueError(f"scan target does not exist: {target}")


def _validate_history_target(root: Path, options: ScanOptions, target_rel: str | None, ref: str) -> bool:
    target = options.root
    validated_ref = _validate_history_ref(root, ref)
    if target_rel is None:
        return False
    # --name-only examines every relevant commit in the selected ref history;
    # unlike ls-tree, git log accepts --all as a revision-set selector.
    revision_args = ["--all"] if ref == "--all" else [validated_ref]
    args = ["log", *revision_args, "-m", "--format=", "--name-only", "-z", "--", target_rel]
    try:
        names = _git(root, *args).split(b"\0")
    except GitError as exc:
        raise ValueError(f"invalid history ref {ref}: {exc}") from exc
    decoded_names = [name.decode("utf-8", errors="surrogateescape") for name in names if name]
    exact = target_rel in decoded_names
    descendants = any(name.startswith(target_rel.rstrip("/") + "/") for name in decoded_names)
    if not exact and not descendants:
        # A rename may hide the old path from path-limited log output. --follow
        # recovers its earlier filename; use it only after the directory-aware
        # query found no matching path.
        follow_args = ["log", *revision_args, "--follow", "--format=", "--name-only", "-z", "--", target_rel]
        try:
            names = _git(root, *follow_args).split(b"\0")
        except GitError as exc:
            raise ValueError(f"invalid history ref {ref}: {exc}") from exc
        decoded_names = [name.decode("utf-8", errors="surrogateescape") for name in names if name]
        exact = target_rel in decoded_names
        descendants = any(name.startswith(target_rel.rstrip("/") + "/") for name in decoded_names)
    if not exact and not descendants:
        if target.is_dir() and not target.is_symlink():
            return False
        raise ValueError(f"scan target does not exist in {ref} history: {target}")
    return exact and not descendants


def scan_staged(
    root: Path,
    options: ScanOptions,
    rules: tuple[Rule, ...],
    ignore_spec: IgnoreMatcher,
    baseline: Baseline | None = None,
) -> ScanResult:
    root = repo_root(root)
    target_rel, _ = _resolve_target_scope(root, options)
    target_is_file = _validate_staged_target(root, options, target_rel)
    result = ScanResult()
    scanned_paths: set[str] = set()
    paths: list[tuple[str, str]] = []
    raw_diff = _git(
        root,
        "diff",
        "--cached",
        "--raw",
        "--diff-filter=ACMRT",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
    )
    raw_fields = raw_diff.split(b"\0")
    cursor = 0
    while cursor < len(raw_fields):
        metadata = raw_fields[cursor]
        cursor += 1
        if not metadata:
            continue
        parts = metadata.split()
        if len(parts) < 5 or not parts[0].startswith(b":"):
            result.errors.append("could not parse staged Git diff metadata")
            continue
        _old_mode, new_mode, _old_oid, new_oid, status = parts[:5]
        path_count = 2 if status[:1] in (b"R", b"C") else 1
        entry_paths = raw_fields[cursor : cursor + path_count]
        cursor += path_count
        if len(entry_paths) != path_count or not entry_paths[-1]:
            result.errors.append("could not parse staged Git diff paths")
            continue
        path = entry_paths[-1].decode("utf-8", errors="surrogateescape")
        if not _path_in_scope(path, target_rel, target_is_file):
            continue
        # Git links and submodules are not regular files and have no blob
        # payload suitable for secret scanning. Typechanges into regular files
        # remain eligible.
        if new_mode in (b"120000", b"160000"):
            result.skipped_files += 1
            continue
        if not target_is_file and ignore_spec.match_file(path):
            result.skipped_files += 1
            continue
        paths.append((path, new_oid.decode("ascii")))

    if not paths:
        return result

    object_ids = [object_id for _path, object_id in paths]
    try:
        metadata_lines = _git_with_input(
            root,
            b"".join(object_id.encode("ascii") + b"\n" for object_id in object_ids),
            "cat-file",
            "--batch-check=%(objecttype) %(objectsize)",
        ).splitlines()
    except GitError as exc:
        result.errors.extend(f"cannot read staged blob for {path}: {exc}" for path, _oid in paths)
        return result
    eligible_specs: list[str] = []
    eligible_paths: list[str] = []
    for index, (path, object_id) in enumerate(paths):
        if index >= len(metadata_lines):
            result.errors.append(f"cannot read staged blob for {path}: missing cat-file metadata")
            continue
        metadata_fields = metadata_lines[index].decode("ascii", errors="replace").split()
        if len(metadata_fields) == 2 and metadata_fields[1] == "missing":
            result.errors.append(f"cannot read staged blob for {path}: object is missing")
            continue
        if len(metadata_fields) != 2:
            result.errors.append(f"cannot read staged blob for {path}: invalid cat-file metadata")
            continue
        object_type, size_text = metadata_fields
        if object_type != "blob":
            result.errors.append(f"cannot read staged blob for {path}: expected blob, got {object_type}")
            continue
        try:
            object_size = int(size_text)
        except ValueError:
            result.errors.append(f"cannot read staged blob for {path}: invalid object size")
            continue
        if object_size > options.max_file_size:
            result.skipped_files += 1
            if not _is_binary_blob(root, object_id):
                result.unverified_files += 1
            continue
        eligible_specs.append(object_id)
        eligible_paths.append(path)

    def scan_staged_blob(index: int, _object_id: str, object_type: str, _size: int, raw: bytes) -> None:
        path = eligible_paths[index]
        if path not in scanned_paths:
            scanned_paths.add(path)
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
        try:
            _stream_cat_file(root, eligible_specs, scan_staged_blob)
        except GitError as exc:
            result.errors.append(f"cannot read staged blob batch: {exc}")
    return result


def scan_history(
    root: Path,
    options: ScanOptions,
    rules: tuple[Rule, ...],
    ignore_spec: IgnoreMatcher,
    baseline: Baseline | None = None,
    ref: str = "--all",
) -> ScanResult:
    """Scan reachable blobs and resolve introducing commits only for hits."""
    root = repo_root(root)
    validated_ref = _validate_history_ref(root, ref)
    target_rel, _ = _resolve_target_scope(root, options)
    target_is_file = _validate_history_target(root, options, target_rel, ref)
    result = ScanResult()
    scanned_paths: set[str] = set()
    tip_non_ignored_paths: dict[str, list[str]] = {}
    tip_ignored_paths: dict[str, list[str]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    reachable_oids: set[str] = set()
    candidate_oids: dict[str, None] = {}
    hint_non_ignored_paths: dict[str, list[str]] = {}
    hint_ignored_paths: dict[str, list[str]] = {}

    rev_list_args = ["rev-list", "--objects", "--all" if ref == "--all" else validated_ref, "--"]
    if target_rel is not None:
        rev_list_args.append(target_rel)
    rev_list_text = _git(root, *rev_list_args).decode("utf-8", errors="surrogateescape")
    for line in rev_list_text.split("\n"):
        if not line:
            continue
        oid, separator, path = line.partition(" ")
        if len(oid) in (40, 64) and all(char in "0123456789abcdefABCDEF" for char in oid):
            candidate_oids.setdefault(oid, None)
            if separator and path and _path_in_scope(path, target_rel, target_is_file):
                _record_object_path(
                    hint_non_ignored_paths, hint_ignored_paths, seen_pairs, ignore_spec, oid, path,
                    target_rel, target_is_file,
                )
    reachable_oids.update(candidate_oids)

    if reachable_oids:
        tip_seen_pairs: set[tuple[str, str]] = set()
        _add_tip_tree_paths(
            root,
            "--all" if ref == "--all" else validated_ref,
            reachable_oids,
            tip_non_ignored_paths,
            tip_ignored_paths,
            tip_seen_pairs,
            ignore_spec,
            target_rel,
            target_is_file,
        )
    all_object_ids = candidate_oids
    if not all_object_ids:
        return result

    object_ids = list(all_object_ids)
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
            count = len(tip_non_ignored_paths.get(object_id, ())) or len(hint_non_ignored_paths.get(object_id, ()))
            ignored_count = len(tip_ignored_paths.get(object_id, ())) or len(hint_ignored_paths.get(object_id, ()))
            result.skipped_files += count + ignored_count or 1
            if not _is_binary_blob(root, object_id):
                result.unverified_files += count or (0 if ignored_count else 1)
            continue
        eligible_oids.append(object_id)

    def scan_history_blob(_index: int, object_id: str, object_type: str, _size: int, raw: bytes) -> None:
        if object_id not in reachable_oids:
            raise GitError(f"git cat-file returned an unknown object: {object_id}")
        known_non_ignored = tip_non_ignored_paths.get(object_id) or hint_non_ignored_paths.get(object_id, [])
        known_ignored = tip_ignored_paths.get(object_id) or hint_ignored_paths.get(object_id, [])
        if object_type != "blob":
            return
        if not is_scannable_bytes(raw, options.max_file_size):
            result.skipped_files += len(known_non_ignored or known_ignored)
            if len(raw) > options.max_file_size:
                result.unverified_files += len(known_non_ignored)
            return
        matches = match_content(raw, rules)
        if not matches:
            if known_non_ignored:
                result.scanned_files += 1
                for path in known_non_ignored:
                    if path not in scanned_paths:
                        scanned_paths.add(path)
                        result.scanned_paths.append(path)
            else:
                if known_ignored:
                    result.skipped_files += len(known_ignored)
                else:
                    result.scanned_files += 1
            return
        first_commit, path_commits = _find_object_history(root, object_id, "--all" if ref == "--all" else validated_ref)
        all_paths = list(tip_non_ignored_paths.get(object_id, []))
        for path in path_commits:
            if (
                _path_in_scope(path, target_rel, target_is_file)
                and (target_is_file or not ignore_spec.match_file(path))
                and path not in all_paths
            ):
                all_paths.append(path)
        if not path_commits and not tip_non_ignored_paths.get(object_id) and not tip_ignored_paths.get(object_id):
            all_paths = list(hint_non_ignored_paths.get(object_id, []))
        if not all_paths:
            result.skipped_files += len(known_ignored)
            return
        result.scanned_files += 1
        for path in all_paths:
            if path not in scanned_paths:
                scanned_paths.add(path)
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
