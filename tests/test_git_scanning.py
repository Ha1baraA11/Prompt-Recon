from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pathspec
import pytest

import promptrecon.git as git_scanning
from promptrecon import cli
from promptrecon.baseline import Baseline
from promptrecon.context import baseline_owner_root, resolve_scan_context
from promptrecon.core import build_ignore_spec, read_worktree_ignore_file_texts, scan_worktree
from promptrecon.models import Rule, ScanOptions, Severity
from promptrecon.rules.defaults import builtin_rules

_REAL_RUN = subprocess.run
_REAL_POPEN = subprocess.Popen


def _git_subcommand(cmd: Sequence[str]) -> str:
    index = 1 if cmd and cmd[0] == "git" else 0
    while index < len(cmd) and cmd[index] == "-c":
        index += 2
    return " ".join(cmd[index:])


def _git(repo: Path, *args: str) -> bytes:
    env = os.environ.copy()
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    completed = _REAL_RUN(["git", *args], cwd=repo, env=env, capture_output=True, check=False)
    if completed.returncode:
        raise AssertionError(completed.stderr.decode("utf-8", errors="replace"))
    return completed.stdout


def _repo(tmp_path: Path, name: str = "repo") -> Path:
    root = tmp_path / name
    root.mkdir()
    env = os.environ.copy()
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    initialized = _REAL_RUN(["git", "init", "-q", "-b", "main"], cwd=root, env=env, capture_output=True, check=False)
    assert initialized.returncode == 0, initialized.stderr.decode("utf-8", errors="replace")
    _git(root, "config", "user.name", "Prompt Recon Test")
    _git(root, "config", "user.email", "promptrecon@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    return root


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", message)
    return _git(root, "rev-parse", "HEAD").decode().strip()


def _secret() -> str:
    return "RECON_" + "TOKEN_" + ("A9B8" * 4)


def _rules() -> tuple[Rule, ...]:
    return (
        Rule(
            id="synthetic_token",
            description="Synthetic test token",
            pattern=r"RECON_TOKEN_[A-Z0-9]{16}",
            severity=Severity.HIGH,
        ),
    )


def _ignore(*patterns: str) -> pathspec.PathSpec:
    return pathspec.GitIgnoreSpec.from_lines(patterns)


def _options(root: Path, max_file_size: int = 2 * 1024 * 1024) -> ScanOptions:
    return ScanOptions(root=root, max_file_size=max_file_size)


def _spy_git(monkeypatch: pytest.MonkeyPatch) -> tuple[list[list[str]], list[list[str]]]:
    run_calls: list[list[str]] = []
    popen_calls: list[list[str]] = []

    def spy_run(args: Any, *call_args: Any, **kwargs: Any) -> Any:
        command = [str(part) for part in args]
        if command and command[0] == "git":
            run_calls.append(command)
        return _REAL_RUN(args, *call_args, **kwargs)

    def spy_popen(args: Any, *call_args: Any, **kwargs: Any) -> Any:
        command = [str(part) for part in args]
        if _git_subcommand(command) == "cat-file --batch":
            popen_calls.append(command)
        return _REAL_POPEN(args, *call_args, **kwargs)

    monkeypatch.setattr(git_scanning.subprocess, "run", spy_run)
    monkeypatch.setattr(git_scanning.subprocess, "Popen", spy_popen)
    return run_calls, popen_calls


def test_history_batches_objects_and_resolves_commit_only_for_hit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "hit.py").write_text(f"payload: {_secret()}\n")
    for index in range(20):
        (root / f"clean-{index}.txt").write_text(f"clean content {index}\n")
    (root / "duplicate.txt").write_text((root / "clean-0.txt").read_text())
    commit = _commit(root, "add files")
    run_calls, popen_calls = _spy_git(monkeypatch)

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert len(result.findings) == 1
    assert result.findings[0].commit == commit
    assert sum(_git_subcommand(call).startswith("log ") for call in run_calls) == 1
    cat_file_runs = [call for call in run_calls if _git_subcommand(call).startswith("cat-file ")]
    assert len(cat_file_runs) == 1
    assert _git_subcommand(cat_file_runs[0]).startswith("cat-file --batch-check=")
    assert len(popen_calls) == 1
    assert _git_subcommand(popen_calls[0]) == "cat-file --batch"


def test_clean_history_never_calls_git_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    for index in range(15):
        (root / f"clean-{index}.txt").write_text(f"no token here {index}\n")
    _commit(root, "add clean files")
    run_calls, _popen_calls = _spy_git(monkeypatch)

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert not result.findings
    assert sum(_git_subcommand(call).startswith("log ") for call in run_calls) == 0


@pytest.mark.skipif(os.name == "nt", reason="Windows does not permit newline in filenames")
def test_newline_named_clean_history_blob_is_batched_without_git_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = _repo(tmp_path)
    (root / "clean\nname.txt").write_text("ordinary clean content\n", encoding="utf-8", newline="\n")
    _commit(root, "add newline clean path")
    run_calls, popen_calls = _spy_git(monkeypatch)
    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    assert not result.findings
    assert sum(_git_subcommand(call).startswith("log ") for call in run_calls) == 0
    checks = [call for call in run_calls if _git_subcommand(call).startswith("cat-file --batch-check=")]
    assert len(checks) == 1
    assert len(popen_calls) == 1


def test_history_keeps_nonignored_name_after_move_to_ignored_path(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "old.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    first_commit = _commit(root, "add visible token")
    _git(root, "mv", "old.py", "ignored.py")
    _commit(root, "move token to ignored path")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore("ignored.py"))

    assert [(finding.path, finding.commit) for finding in result.findings] == [("old.py", first_commit)]


def test_history_skips_blob_that_only_existed_at_ignored_paths(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "ignored.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _commit(root, "add ignored token")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore("ignored.py"))

    assert not result.findings
    assert result.scanned_files == 0
    assert result.skipped_files >= 1


def test_history_reports_all_paths_for_shared_blob(tmp_path: Path):
    root = _repo(tmp_path)
    shared = f"payload: {_secret()}\n"
    (root / "a.py").write_text(shared)
    (root / "nested").mkdir()
    (root / "nested" / "b.py").write_text(shared)
    commit = _commit(root, "add shared blob at two paths")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert {finding.path for finding in result.findings} == {"a.py", "nested/b.py"}
    assert len({finding.fingerprint for finding in result.findings}) == 2
    assert {finding.commit for finding in result.findings} == {commit}

    filtered = git_scanning.scan_history(root, _options(root), _rules(), _ignore("a.py"))
    assert [finding.path for finding in filtered.findings] == ["nested/b.py"]


def test_history_tracks_each_path_across_renames_with_one_blob_scan_and_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = _repo(tmp_path)
    shared = f"payload: {_secret()}\n"
    (root / "a.py").write_text(shared, encoding="utf-8", newline="\n")
    (root / "b.py").write_text(shared, encoding="utf-8", newline="\n")
    first = _commit(root, "add shared blob")
    _git(root, "mv", "b.py", "c.py")
    second = _commit(root, "rename b to c")
    _git(root, "mv", "c.py", "d.py")
    third = _commit(root, "rename c to d")

    run_calls, _popen_calls = _spy_git(monkeypatch)
    match_calls: list[tuple[bytes, tuple[Rule, ...]]] = []
    original_match = git_scanning.match_content

    def spy_match(content: str | bytes, rules: Any) -> Any:
        match_calls.append((content if isinstance(content, bytes) else content.encode(), tuple(rules)))
        return original_match(content, match_calls[-1][1])

    monkeypatch.setattr(git_scanning, "match_content", spy_match)

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    findings = {finding.path: finding for finding in result.findings}
    assert set(findings) == {"a.py", "b.py", "c.py", "d.py"}
    assert findings["a.py"].commit == first
    assert findings["b.py"].commit == first
    assert findings["c.py"].commit == second
    assert findings["d.py"].commit == third
    assert len({finding.fingerprint for finding in findings.values()}) == 4
    assert len(match_calls) == 1
    assert match_calls[0][0] == shared.encode()
    assert sum(_git_subcommand(call).startswith("log ") for call in run_calls) == 1


@pytest.mark.parametrize("hooks_path", ["custom-hooks", "absolute", None])
@pytest.mark.parametrize("worktree", [False, True])
def test_hook_path_respects_core_hooks_path_and_worktrees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    hooks_path: str | None, worktree: bool,
):
    root = _repo(tmp_path)
    (root / "tracked.txt").write_text("clean\n")
    _commit(root, "initial commit")
    if worktree:
        linked = tmp_path / "linked"
        _git(root, "worktree", "add", "-qb", "linked", str(linked))
        target = linked
    else:
        target = root

    if hooks_path is not None:
        configured_path = tmp_path / "absolute-hooks" if hooks_path == "absolute" else target / hooks_path
        _git(root, "config", "core.hooksPath", str(configured_path) if hooks_path == "absolute" else hooks_path)
    else:
        configured_path = root / ".git" / "hooks"
        if worktree:
            # Default hooks live in the shared git directory for linked worktrees.
            configured_path = Path(_git(target, "rev-parse", "--git-path", "hooks").decode().strip())
            if not configured_path.is_absolute():
                configured_path = target / configured_path

    expected = configured_path / "pre-commit"
    assert git_scanning.pre_commit_hook_path(target) == expected
    monkeypatch.chdir(target)

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["hook", "install"])
    assert exit_info.value.code == 0
    assert expected.is_file()
    assert "Managed by Prompt-Recon" in expected.read_text(encoding="utf-8")
    capsys.readouterr()
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["doctor", str(target)])
    assert exit_info.value.code == 0
    assert "managed by Prompt-Recon" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["hook", "uninstall"])
    assert exit_info.value.code == 0
    assert not expected.exists()


def _invoke_hook(args: list[str]) -> int:
    try:
        cli.main(["hook", *args])
    except SystemExit as exc:
        return int(exc.code)
    return 0


def test_hook_integrity_protects_edits_and_force_backups(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    assert _invoke_hook(["install"]) == 0
    intact = hook.read_bytes()
    assert b"# Managed-SHA256: " in intact and cli._managed_hook_status(intact) == "intact"
    hook.write_bytes(intact + b"# user addition\n")
    edited = hook.read_bytes()
    assert _invoke_hook(["install"]) == 2
    assert _invoke_hook(["uninstall"]) == 2
    assert hook.read_bytes() == edited
    if os.name != "nt":
        hook.chmod(0o640)
    for backup_name in ("pre-commit.bak", "pre-commit.bak.1", "pre-commit.bak.2"):
        original = hook.read_bytes()
        original_mode = hook.stat().st_mode
        assert _invoke_hook(["install", "--force"]) == 0
        backup = hook.with_name(backup_name)
        assert backup.read_bytes() == original
        if os.name != "nt":
            assert backup.stat().st_mode == original_mode
        # Make the next install require another backup.
        hook.write_bytes(b"third party\n")
    assert hook.with_name("pre-commit.bak.2").exists()


def test_hook_force_backup_failure_preserves_original(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    original = b"third party hook\n"
    hook.write_bytes(original)
    monkeypatch.setattr(cli.os, "open", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("backup failed")))
    assert _invoke_hook(["install", "--force"]) == 2
    assert hook.read_bytes() == original
    assert not hook.with_name("pre-commit.bak").exists()


@pytest.mark.parametrize("target", ["symlink", "dangling", "hardlink", "directory", "fifo"])
def test_hook_install_refuses_unsafe_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], target: str
):
    if target == "fifo" and (os.name == "nt" or not hasattr(os, "mkfifo")):
        pytest.skip("FIFO is unavailable")
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    other = tmp_path / "other"
    other.write_bytes(b"third party\n")
    missing = tmp_path / "missing"
    try:
        if target == "symlink":
            hook.symlink_to(other)
        elif target == "dangling":
            hook.symlink_to(missing)
        elif target == "hardlink":
            os.link(other, hook)
        elif target == "directory":
            hook.mkdir()
        else:
            os.mkfifo(hook)
    except OSError:
        pytest.skip("symlink creation is unavailable")
    assert _invoke_hook(["install", "--force"]) == 2
    assert _invoke_hook(["uninstall"]) == 2
    assert not missing.exists()
    assert hook.is_symlink() if target in ("symlink", "dangling") else True
    with pytest.raises(SystemExit) as doctor_exit:
        cli.main(["doctor", str(root)])
    assert doctor_exit.value.code == 0
    assert "unsafe hook target" in capsys.readouterr().out


@pytest.mark.parametrize("legacy", [
    b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH="/tmp/package:$PYTHONPATH"\ncd "/tmp/repo"\nexec "/usr/bin/python3" -m promptrecon.hooks.pre_commit\n',
    b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH=\'C:\\pkg\'"${PYTHONPATH:+;$PYTHONPATH}"\nexec \'C:\\Python313\\python.exe\' -m promptrecon.hooks.pre_commit\n',
    None,
])
def test_hook_recognizes_legacy_templates_and_rejects_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], legacy: bytes | None
):
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    if legacy is None:
        package = cli.Path(cli.__file__).resolve().parent.parent
        pyexpr = f'{cli.shlex.quote(str(package))}"${{PYTHONPATH:+{os.pathsep}$PYTHONPATH}}"'
        legacy = f'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH={pyexpr}\nexec {cli.shlex.quote(sys.executable)} -m promptrecon.hooks.pre_commit\n'.encode()
    assert cli._managed_hook_status(legacy) == "intact"
    truncated = b"#!/bin/sh\n# Managed by Prompt-Recon\n"
    assert cli._managed_hook_status(truncated) == "modified"
    hook.write_bytes(truncated)
    with pytest.raises(SystemExit) as doctor_exit:
        cli.main(["doctor", str(root)])
    assert doctor_exit.value.code == 0
    assert "modification or integrity mismatch" in capsys.readouterr().out
    assert _invoke_hook(["uninstall"]) == 2
    assert hook.read_bytes() == truncated


def test_hook_custom_hooks_path_and_linked_worktree_protect_modifications_and_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    _commit(root, "initial")
    custom_hooks = tmp_path / "shared-hooks"
    custom_hooks.mkdir()
    _git(root, "config", "core.hooksPath", str(custom_hooks))
    linked = tmp_path / "linked-worktree"
    _git(root, "worktree", "add", "-q", "-b", "wt-branch", str(linked))
    monkeypatch.chdir(linked)
    hook = custom_hooks / "pre-commit"
    assert _invoke_hook(["install"]) == 0
    hook.write_bytes(hook.read_bytes() + b"echo keep-me\n")
    assert _invoke_hook(["install"]) == 2
    assert _invoke_hook(["uninstall"]) == 2
    assert _invoke_hook(["install", "--force"]) == 0
    assert hook.with_name("pre-commit.bak").exists()
    assert _invoke_hook(["uninstall"]) == 0
    missing = tmp_path / "missing-worktree-hook"
    try:
        hook.symlink_to(missing)
    except OSError:
        pytest.skip("symlink creation is unavailable")
    assert _invoke_hook(["install", "--force"]) == 2
    assert not missing.exists()


@pytest.mark.parametrize(
    "raw",
    [
        b"# Managed by Prompt-Recon\xff\n",
        b"#!/bin/sh\r\n# Managed by Prompt-Recon\r\n",
        b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH="/unclosed\ncd "/tmp"\nexec "py" -m promptrecon.hooks.pre_commit\n',
        b"#!/bin/sh\n# Managed by Prompt-Recon\nnot-export\nexec py -m promptrecon.hooks.pre_commit\n",
        b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH=\'unclosed"${PYTHONPATH:+:$PYTHONPATH}"\nexec py -m promptrecon.hooks.pre_commit\n',
        b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH=/pkg;evil\nexec py -m promptrecon.hooks.pre_commit\n',
        b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH=/pkg"${PYTHONPATH:+:$PYTHONPATH}"\nexec "unclosed\n',
        b'#!/bin/sh\n# Managed by Prompt-Recon\nexport PYTHONPATH=/pkg"${PYTHONPATH:+:$PYTHONPATH}"\nexec py -m other.module\n',
    ],
)
def test_managed_hook_status_rejects_malformed_or_tampered_variants(raw: bytes):
    assert cli._managed_hook_status(raw) == "modified"


def test_hook_atomic_write_and_backup_cleanup_on_io_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    original = b"#!/bin/sh\necho keep\n"
    hook.write_bytes(original)

    monkeypatch.setattr(cli.os, "chmod", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("chmod failed")))
    assert _invoke_hook(["install", "--force"]) == 2
    assert hook.read_bytes() == original
    assert not hook.with_name("pre-commit.bak").exists()

    monkeypatch.undo()
    monkeypatch.chdir(root)
    monkeypatch.setattr(cli.os, "replace", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("replace failed")))
    assert _invoke_hook(["install", "--force"]) == 2
    assert hook.read_bytes() == original
    assert not list(hook.parent.glob(".pre-commit.*"))


def test_history_ref_isolation_and_introducing_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "clean.txt").write_text("clean\n")
    _commit(root, "main base")
    _git(root, "checkout", "-qb", "feature")
    (root / "feature.py").write_text(f"payload: {_secret()}\n")
    feature_commit = _commit(root, "add feature token")
    _git(root, "checkout", "main")
    run_calls, _popen_calls = _spy_git(monkeypatch)

    main_result = git_scanning.scan_history(root, _options(root), _rules(), _ignore(), ref="main")
    feature_result = git_scanning.scan_history(root, _options(root), _rules(), _ignore(), ref="feature")

    assert not main_result.findings
    assert len(feature_result.findings) == 1
    assert feature_result.findings[0].commit == feature_commit
    assert all(
        "--all" not in _git_subcommand(call)
        for call in run_calls
        if _git_subcommand(call).startswith("log ")
    )


def test_oversized_history_blob_is_not_sent_to_batch_reader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "large.bin").write_bytes(b"x" * 4096)
    (root / "hit.py").write_text(f"payload: {_secret()}\n")
    _commit(root, "add large and small files")
    large_oid = _git(root, "rev-parse", "HEAD:large.bin").decode().strip()
    original_stream = git_scanning._stream_cat_file
    submitted_specs: list[str] = []

    def spy_stream(repo: Path, specs: list[str], callback: Any) -> None:
        submitted_specs.extend(specs)
        original_stream(repo, specs, callback)

    monkeypatch.setattr(git_scanning, "_stream_cat_file", spy_stream)

    result = git_scanning.scan_history(root, _options(root, max_file_size=100), _rules(), _ignore())

    assert result.skipped_files >= 1
    assert large_oid not in submitted_specs
    assert len(result.findings) == 1


def test_binary_skip_and_baseline_suppression_for_history_and_staged(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "history.py").write_text(f"payload: {_secret()}\n")
    (root / "binary.bin").write_bytes(b"prefix\0binary")
    _commit(root, "add history token and binary")

    history = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert len(history.findings) == 1
    assert history.skipped_files >= 1
    history_baseline = Baseline(frozenset({history.findings[0].fingerprint}))
    suppressed_history = git_scanning.scan_history(
        root, _options(root), _rules(), _ignore(), baseline=history_baseline
    )
    assert not suppressed_history.findings
    assert suppressed_history.suppressed_findings == 1

    (root / "staged.py").write_text(f"payload: {_secret()}\n")
    _git(root, "add", "staged.py")
    staged = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert len(staged.findings) == 1
    staged_baseline = Baseline(frozenset({staged.findings[0].fingerprint}))
    suppressed_staged = git_scanning.scan_staged(
        root, _options(root), _rules(), _ignore(), baseline=staged_baseline
    )
    assert not suppressed_staged.findings
    assert suppressed_staged.suppressed_findings == 1


def test_staged_uses_index_content_and_skips_oversized_blobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "tracked.py").write_text("payload: clean\n")
    _commit(root, "initial clean file")

    (root / "tracked.py").write_text(f"payload: {_secret()}\n")
    _git(root, "add", "tracked.py")
    (root / "tracked.py").write_text("payload: unstaged clean edit\n")
    (root / "large.bin").write_bytes(b"y" * 4096)
    _git(root, "add", "large.bin")
    (root / "ignored.py").write_text(f"payload: {_secret()}\n")
    _git(root, "add", "ignored.py")
    original_stream = git_scanning._stream_cat_file
    submitted_specs: list[str] = []

    def spy_stream(repo: Path, specs: list[str], callback: Any) -> None:
        submitted_specs.extend(specs)
        original_stream(repo, specs, callback)

    monkeypatch.setattr(git_scanning, "_stream_cat_file", spy_stream)

    result = git_scanning.scan_staged(root, _options(root, max_file_size=100), _rules(), _ignore("ignored.py"))

    assert [finding.path for finding in result.findings] == ["tracked.py"]
    assert result.skipped_files >= 2
    assert result.scanned_files == 1
    assert "large.bin" not in "\n".join(submitted_specs)
    assert "ignored.py" not in "\n".join(submitted_specs)


def test_staged_disables_git_configuration_and_external_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "staged.py").write_text("payload: clean\n")
    _git(root, "add", "staged.py")
    run_calls, _popen_calls = _spy_git(monkeypatch)

    git_scanning.scan_staged(root, _options(root), _rules(), _ignore())

    diff_calls = [call for call in run_calls if _git_subcommand(call).startswith("diff ")]
    assert len(diff_calls) == 1
    assert diff_calls[0][:3] == ["git", "-c", "core.fsmonitor=false"]
    diff_command = _git_subcommand(diff_calls[0])
    assert diff_command.startswith("diff --cached ")
    assert "--no-ext-diff" in diff_command
    assert "--no-textconv" in diff_command


def test_staged_typechanges_scan_regular_and_skip_links_and_submodules(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "change.py").write_text("clean\n", encoding="utf-8", newline="\n")
    _commit(root, "initial regular file")
    # Construct a symlink index entry directly so this works without symlink
    # privileges on Windows.
    payload = b"target"
    link_oid = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=payload, capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"120000,{link_oid},change.py")
    _git(root, "commit", "-qm", "record symlink mode")
    regular_payload = f"payload: {_secret()}\n".encode()
    (root / "change.py").write_bytes(regular_payload)
    regular_oid = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=regular_payload, capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"100644,{regular_oid},change.py")
    raw_entries = _git(root, "diff", "--cached", "--raw", "-z").split(b"\0")
    assert any(entry.endswith(b" T") for entry in raw_entries)
    typechange = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert [finding.path for finding in typechange.findings] == ["change.py"]

    # A regular file replaced by a staged symlink is intentionally skipped.
    _git(root, "commit", "-qm", "record regular mode")
    link_oid = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=payload, capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"120000,{link_oid},change.py")
    raw_entries = _git(root, "diff", "--cached", "--raw", "-z").split(b"\0")
    assert any(entry.endswith(b" T") for entry in raw_entries)
    result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert result.findings == []
    assert result.errors == []
    assert result.skipped_files == 1

    commit_oid = _git(root, "rev-parse", "HEAD").decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"160000,{commit_oid},change.py")
    result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert result.findings == []
    assert result.errors == []
    assert result.skipped_files == 1


def test_read_staged_blob_requires_regular_stage_zero_entry(tmp_path: Path):
    root = _repo(tmp_path)
    target = root / "config.txt"
    target.write_text("stage zero\n", encoding="utf-8", newline="\n")
    _git(root, "add", "config.txt")
    assert git_scanning.read_staged_blob(root, "config.txt") == b"stage zero\n"

    link_oid = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=b"target", capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"120000,{link_oid},config.txt")
    assert git_scanning.read_staged_blob(root, "config.txt") is None

    regular_oid = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=b"conflict", capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--force-remove", "config.txt")
    index_info = "".join(f"100644 {regular_oid} {stage}\tconfig.txt\n" for stage in (1, 2, 3))
    _REAL_RUN(
        ["git", "update-index", "--index-info"], cwd=root, input=index_info.encode(), capture_output=True,
        check=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    )
    assert git_scanning.read_staged_blob(root, "config.txt") is None


def test_staged_blob_metadata_failures_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "staged.txt").write_text("ordinary staged content\n", encoding="utf-8", newline="\n")
    _git(root, "add", "staged.txt")
    metadata_cases = (
        (b"", "missing cat-file metadata"),
        (b"blob", "invalid cat-file metadata"),
        (b"tree 1\n", "expected blob"),
        (b"blob invalid\n", "invalid object size"),
        (b"blob missing\n", "object is missing"),
        (b"missing\n", "invalid cat-file metadata"),
    )
    for metadata, message in metadata_cases:
        monkeypatch.setattr(git_scanning, "_git_with_input", lambda *_args, _metadata=metadata: _metadata)
        result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
        assert result.errors
        assert message in result.errors[0]


def test_staged_blob_batch_check_failure_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "staged.txt").write_text("ordinary staged content\n", encoding="utf-8", newline="\n")
    _git(root, "add", "staged.txt")

    def fail_batch(*_args: Any, **_kwargs: Any) -> bytes:
        raise git_scanning.GitError("batch check failed")

    monkeypatch.setattr(git_scanning, "_git_with_input", fail_batch)
    result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert result.errors == ["cannot read staged blob for staged.txt: batch check failed"]


def test_staged_raw_diff_parse_errors_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    (root / "staged.txt").write_text("ordinary staged content\n", encoding="utf-8", newline="\n")
    _git(root, "add", "staged.txt")
    original_git = git_scanning._git

    def malformed_diff(repo: Path, *args: str) -> bytes:
        if args and args[0] == "diff":
            return b"not raw metadata\0"
        return original_git(repo, *args)

    monkeypatch.setattr(git_scanning, "_git", malformed_diff)
    result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert result.errors == ["could not parse staged Git diff metadata"]


def test_context_resolves_nested_missing_targets_and_non_git_fallbacks(tmp_path: Path):
    root = _repo(tmp_path)
    nested = root / "nested"
    nested.mkdir()
    context = resolve_scan_context(nested / "deeper" / "missing.py", staged=True)
    assert context.project_root == root.resolve()
    assert context.relative_target == "nested/deeper/missing.py"

    outside = tmp_path / "outside" / "missing.py"
    with pytest.raises(ValueError, match="does not exist"):
        resolve_scan_context(outside, history=True)
    ordinary_missing = tmp_path / "ordinary-missing.py"
    with pytest.raises(ValueError, match="does not exist"):
        resolve_scan_context(ordinary_missing)

    standalone = tmp_path / ".promptrecon.baseline.json"
    standalone.write_text("{}\n", encoding="utf-8", newline="\n")
    assert baseline_owner_root(standalone) == tmp_path.resolve()


def test_context_resolves_linked_worktree_and_nested_git_roots(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "tracked.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    _commit(root, "add tracked file")
    linked = tmp_path / "linked-worktree"
    _git(root, "worktree", "add", "-qb", "linked", str(linked))
    linked_context = resolve_scan_context(linked / "tracked.txt", staged=True)
    assert linked_context.project_root == linked.resolve()
    assert linked_context.relative_target == "tracked.txt"

    nested = root / "nested-repo"
    nested.mkdir()
    initialized = _REAL_RUN(
        ["git", "init", "-q", "-b", "main"], cwd=nested,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
        capture_output=True, check=False,
    )
    assert initialized.returncode == 0, initialized.stderr.decode("utf-8", errors="replace")
    nested_target = nested / "deep" / "missing.txt"
    nested_context = resolve_scan_context(nested_target, history=True)
    assert nested_context.project_root == nested.resolve()
    assert nested_context.relative_target == "deep/missing.txt"

    if os.name != "nt":
        other = _repo(tmp_path, "other-repo")
        (other / "inner").mkdir()
        (root / "src").symlink_to(other, target_is_directory=True)
        in_repo_symlink = resolve_scan_context(root / "src" / "inner" / "x.txt", staged=True)
        assert in_repo_symlink.project_root == root.resolve()
        assert in_repo_symlink.relative_target == "src/inner/x.txt"
        alias_root = tmp_path / "repo-alias"
        alias_root.symlink_to(root, target_is_directory=True)
        aliased = resolve_scan_context(alias_root / "src" / "inner" / "x.txt", history=True)
        assert aliased.project_root == root.resolve()
        assert aliased.relative_target == "src/inner/x.txt"

def test_staged_missing_object_is_reported_as_error_and_cli_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    root = _repo(tmp_path)
    (root / "staged.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "staged.py")
    object_id = _git(root, "ls-files", "-s", "--", "staged.py").decode().split()[1]
    object_path = root / ".git" / "objects" / object_id[:2] / object_id[2:]
    object_path.chmod(0o666)
    object_path.unlink()

    result = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())

    assert result.errors
    assert "staged.py" in result.errors[0]
    monkeypatch.chdir(root)
    with pytest.raises(SystemExit) as raised:
        cli.main(["scan", "--staged", "--format", "json", "--output", "-"])
    assert raised.value.code == 2
    captured = capsys.readouterr()
    assert "staged.py" in captured.out + captured.err


def test_staged_and_history_accept_missing_index_or_historical_targets(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "old.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _commit(root, "add historical file")
    _git(root, "mv", "old.py", "renamed.py")
    _commit(root, "rename historical file")
    (root / "staged.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "staged.py")
    (root / "staged.py").unlink()

    staged = git_scanning.scan_staged(root, _options(root / "staged.py"), _rules(), _ignore())
    historical_all = git_scanning.scan_history(root, _options(root / "old.py"), _rules(), _ignore())
    historical_head = git_scanning.scan_history(
        root, _options(root / "old.py"), _rules(), _ignore(), ref="HEAD"
    )
    assert [finding.path for finding in staged.findings] == ["staged.py"]
    assert [finding.path for finding in historical_all.findings] == ["old.py"]
    assert [finding.path for finding in historical_head.findings] == ["old.py"]

    with pytest.raises(ValueError, match="does not exist"):
        git_scanning.scan_staged(root, _options(root / "never.py"), _rules(), _ignore())
    with pytest.raises(ValueError, match="does not exist"):
        git_scanning.scan_history(root, _options(root / "never.py"), _rules(), _ignore())
    with pytest.raises(ValueError, match="does not exist"):
        git_scanning.scan_history(root, _options(root / "never.py"), _rules(), _ignore(), ref="HEAD")
    with pytest.raises(ValueError, match="invalid history ref"):
        git_scanning.scan_history(root, _options(root / "never.py"), _rules(), _ignore(), ref="missing-ref")


def test_staged_subdirectory_and_single_file_targets_are_scoped(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "sub").mkdir()
    (root / "root.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    (root / "sub" / "secret.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "root.py", "sub/secret.py")

    directory_result = git_scanning.scan_staged(
        root, _options(root / "sub"), _rules(), _ignore()
    )
    file_result = git_scanning.scan_staged(
        root, _options(root / "sub" / "secret.py"), _rules(), _ignore()
    )

    assert [finding.path for finding in directory_result.findings] == ["sub/secret.py"]
    assert directory_result.scanned_paths == ["sub/secret.py"]
    assert [finding.path for finding in file_result.findings] == ["sub/secret.py"]
    assert file_result.scanned_paths == ["sub/secret.py"]


def test_history_subdirectory_and_single_file_targets_exclude_shared_out_of_scope_blob(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "sub").mkdir()
    shared = f"payload: {_secret()}\n"
    (root / "root.py").write_text(shared, encoding="utf-8", newline="\n")
    (root / "sub" / "secret.py").write_text(shared, encoding="utf-8", newline="\n")
    _commit(root, "add shared token inside and outside target")

    directory_result = git_scanning.scan_history(
        root, _options(root / "sub"), _rules(), _ignore()
    )
    file_result = git_scanning.scan_history(
        root, _options(root / "sub" / "secret.py"), _rules(), _ignore()
    )

    assert [finding.path for finding in directory_result.findings] == ["sub/secret.py"]
    assert directory_result.scanned_paths == ["sub/secret.py"]
    assert [finding.path for finding in file_result.findings] == ["sub/secret.py"]
    assert file_result.scanned_paths == ["sub/secret.py"]


@pytest.mark.parametrize("destination,ignored", [("sub/ignored.py", True), ("outside.py", False)])
def test_history_subdirectory_keeps_old_path_after_move_out_of_scope_or_into_ignore(
    tmp_path: Path, destination: str, ignored: bool
):
    root = _repo(tmp_path)
    (root / "sub").mkdir()
    (root / "sub" / "old.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    first_commit = _commit(root, "add token in target")
    (root / destination).parent.mkdir(parents=True, exist_ok=True)
    _git(root, "mv", "sub/old.py", destination)
    _commit(root, "move token")

    ignores = _ignore("sub/ignored.py") if ignored else _ignore()
    result = git_scanning.scan_history(root, _options(root / "sub"), _rules(), ignores)

    assert [(finding.path, finding.commit) for finding in result.findings] == [
        ("sub/old.py", first_commit)
    ]
    assert set(result.scanned_paths) == {"sub/old.py"}


def _merge_no_ff(root: Path, branch: str, message: str) -> str:
    _git(root, "merge", "--no-ff", "-m", message, branch)
    return _git(root, "rev-parse", "HEAD").decode().strip()


@pytest.mark.parametrize("delete_after_merge", [False, True])
def test_merge_added_file_history_and_single_file_target_attribute_merge(
    tmp_path: Path, delete_after_merge: bool
):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("base\n", encoding="utf-8", newline="\n")
    _commit(root, "base")
    _git(root, "checkout", "-qb", "feature")
    (root / "feature.txt").write_text("feature side\n", encoding="utf-8", newline="\n")
    _commit(root, "advance feature")
    _git(root, "checkout", "main")
    (root / "main.txt").write_text("main side\n", encoding="utf-8", newline="\n")
    _commit(root, "advance main")
    _git(root, "merge", "--no-ff", "--no-commit", "feature")
    (root / "merge-added.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    merge_commit = _commit(root, "merge with newly added file")
    if delete_after_merge:
        (root / "merge-added.py").unlink()
        deletion_commit = _commit(root, "delete merge-added file")
    else:
        deletion_commit = None

    full_result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    file_result = git_scanning.scan_history(
        root, _options(root / "merge-added.py"), _rules(), _ignore()
    )

    for result in (full_result, file_result):
        assert [(finding.path, finding.commit) for finding in result.findings] == [
            ("merge-added.py", merge_commit)
        ]
        assert result.errors == []
    assert deletion_commit != merge_commit


def test_merge_conflict_resolution_new_blob_is_introduced_by_merge(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("base\n", encoding="utf-8", newline="\n")
    _commit(root, "base")
    _git(root, "checkout", "-qb", "feature")
    (root / "conflict.py").write_text("feature side\n", encoding="utf-8", newline="\n")
    _commit(root, "feature adds conflict file")
    _git(root, "checkout", "main")
    (root / "conflict.py").write_text("main side\n", encoding="utf-8", newline="\n")
    _commit(root, "main adds conflict file")
    merged = _REAL_RUN(
        ["git", "-c", "core.fsmonitor=false", "merge", "--no-ff", "-m", "merge conflict", "feature"],
        cwd=root,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        check=False,
    )
    assert merged.returncode != 0
    (root / "conflict.py").write_text(
        f"resolved payload: {_secret()}\n", encoding="utf-8", newline="\n"
    )
    merge_commit = _commit(root, "resolve conflict with new token")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert [(finding.path, finding.commit) for finding in result.findings] == [
        ("conflict.py", merge_commit)
    ]


def test_file_renamed_during_merge_attributes_new_and_old_paths_correctly(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "old.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    original_commit = _commit(root, "add original token")
    _git(root, "checkout", "-qb", "feature")
    (root / "feature.txt").write_text("advance feature\n", encoding="utf-8", newline="\n")
    _commit(root, "advance feature")
    _git(root, "checkout", "main")
    (root / "main.txt").write_text("advance main\n", encoding="utf-8", newline="\n")
    _commit(root, "advance main")
    _git(root, "merge", "--no-ff", "--no-commit", "feature")
    _git(root, "mv", "old.py", "new.py")
    merge_commit = _commit(root, "merge with rename")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    findings = {finding.path: finding.commit for finding in result.findings}
    assert findings["new.py"] == merge_commit
    assert findings["old.py"] == original_commit


def test_file_introduced_on_parent_branch_keeps_parent_commit_after_merge(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("base\n", encoding="utf-8", newline="\n")
    _commit(root, "base")
    _git(root, "checkout", "-qb", "feature")
    (root / "branch-added.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    feature_commit = _commit(root, "introduce token on feature")
    _git(root, "checkout", "main")
    (root / "main.txt").write_text("advance main\n", encoding="utf-8", newline="\n")
    _commit(root, "advance main")
    merge_commit = _merge_no_ff(root, "feature", "merge feature")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    assert [(finding.path, finding.commit) for finding in result.findings] == [
        ("branch-added.py", feature_commit)
    ]
    assert feature_commit != merge_commit


def test_shared_blob_present_on_both_merge_parents_keeps_original_commit(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "shared.py").write_text(
        f"payload: {_secret()}\n", encoding="utf-8", newline="\n"
    )
    original_commit = _commit(root, "introduce shared token")
    _git(root, "checkout", "-qb", "feature")
    (root / "feature.txt").write_text("feature side\n", encoding="utf-8", newline="\n")
    _commit(root, "advance feature")
    _git(root, "checkout", "main")
    (root / "main.txt").write_text("main side\n", encoding="utf-8", newline="\n")
    _commit(root, "advance main")
    merge_commit = _merge_no_ff(root, "feature", "merge shared blob")

    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())

    findings = {finding.path: finding.commit for finding in result.findings}
    assert findings["shared.py"] == original_commit
    assert merge_commit not in findings.values()


def test_object_history_never_uses_deletion_as_introducing_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = _repo(tmp_path)
    (root / "deleted.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    introduction = _commit(root, "add token")
    object_id = _git(root, "rev-parse", "HEAD:deleted.py").decode().strip()
    (root / "deleted.py").unlink()
    deletion = _commit(root, "delete token")

    first_commit, path_commits = git_scanning._find_object_history(root, object_id, "HEAD")

    assert first_commit == introduction
    assert first_commit != deletion
    assert path_commits["deleted.py"] == introduction

    # Even if Git returns only a deletion record, never attribute it as the introducer.
    deletion_only = (
        f"\x01{deletion}\n:100644 000000 {object_id} {'0' * 40} D\0deleted.py\0".encode()
    )
    monkeypatch.setattr(git_scanning, "_git", lambda *_args, **_kwargs: deletion_only)
    assert git_scanning._find_object_history(root, object_id, "HEAD") == (None, {})


def test_single_file_history_target_accepts_merge_commit_ref(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("base\n", encoding="utf-8", newline="\n")
    _commit(root, "base")
    _git(root, "checkout", "-qb", "feature")
    (root / "feature.txt").write_text("advance feature\n", encoding="utf-8", newline="\n")
    _commit(root, "advance feature")
    _git(root, "checkout", "main")
    (root / "main.txt").write_text("advance main\n", encoding="utf-8", newline="\n")
    _commit(root, "advance main")
    _git(root, "merge", "--no-ff", "--no-commit", "feature")
    (root / "merge-ref.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    merge_commit = _commit(root, "merge introducing file")

    result = git_scanning.scan_history(
        root, _options(root / "merge-ref.py"), _rules(), _ignore(), ref=merge_commit
    )

    assert [(finding.path, finding.commit) for finding in result.findings] == [
        ("merge-ref.py", merge_commit)
    ]


@pytest.mark.parametrize("mode", ["history", "staged"])
def test_baseline_create_subdirectory_keeps_target_scope(tmp_path: Path, mode: str):
    root = _repo(tmp_path)
    (root / "sub").mkdir()
    (root / "root.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    (root / "sub" / "clean.py").write_text("payload: clean\n", encoding="utf-8", newline="\n")
    _commit(root, "add files")
    if mode == "staged":
        (root / "root.py").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
        _git(root, "add", "root.py")

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["baseline", "create", str(root / "sub"), f"--{mode}"])
    assert exit_info.value.code == 0

    baseline_data = json.loads((root / ".promptrecon.baseline.json").read_text(encoding="utf-8"))
    assert baseline_data["entries"] == []
    assert baseline_data["scope"] == {"type": mode, "target": "sub", **({"ref": "--all"} if mode == "history" else {})}


def test_unicode_and_space_paths_work_in_worktree_staged_and_history_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    root = _repo(tmp_path, "项目 目录")
    target = root / "子目录" / "密钥 文件.py"
    target.parent.mkdir()
    target.write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    run_calls, popen_calls = _spy_git(monkeypatch)

    options = ScanOptions(root=target, project_root=root)
    worktree = scan_worktree(options, _rules(), _ignore())
    assert [finding.path for finding in worktree.findings] == ["子目录/密钥 文件.py"]

    _git(root, "add", "子目录/密钥 文件.py")
    staged = git_scanning.scan_staged(root, options, _rules(), _ignore())
    assert [finding.path for finding in staged.findings] == ["子目录/密钥 文件.py"]

    _commit(root, "add unicode path")
    history = git_scanning.scan_history(root, options, _rules(), _ignore())
    assert [finding.path for finding in history.findings] == ["子目录/密钥 文件.py"]
    assert run_calls
    assert all(
        call[1:4] == ["-c", "core.fsmonitor=false", "-c"]
        and call[4:6] == ["core.quotepath=false", "rev-list"]
        for call in run_calls
        if "rev-list" in call
    )
    assert popen_calls and all(
        "core.quotepath=false" in call for call in popen_calls
    )


@pytest.mark.skipif(os.name == "nt", reason="Windows symlink creation may require elevated privileges")
def test_git_scans_ignore_replaced_worktree_symlink_at_target(tmp_path: Path):
    root = _repo(tmp_path)
    target = root / "secret.py"
    target.write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "secret.py")
    _commit(root, "add secret")
    # Keep the same secret blob staged as a change after recording it in
    # history, so both scanners have Git data independent of the worktree.
    _git(root, "update-index", "--force-remove", "secret.py")
    staged_payload = f"payload: RECON_TOKEN_{'B8' * 8}\n".encode()
    object_id = _REAL_RUN(
        ["git", "hash-object", "-w", "--stdin"], cwd=root, input=staged_payload,
        capture_output=True, check=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    ).stdout.decode().strip()
    _git(root, "update-index", "--add", "--cacheinfo", f"100644,{object_id},secret.py")
    outside = tmp_path / "clean.txt"
    outside.write_text("clean content\n", encoding="utf-8", newline="\n")
    target.unlink()
    target.symlink_to(outside)

    staged_all = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    staged_target = git_scanning.scan_staged(root, _options(target), _rules(), _ignore())
    history_all = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    history_target = git_scanning.scan_history(root, _options(target), _rules(), _ignore())

    assert [finding.path for finding in staged_all.findings] == ["secret.py"]
    assert [finding.path for finding in staged_target.findings] == ["secret.py"]
    assert [finding.path for finding in history_all.findings] == ["secret.py"]
    assert [finding.path for finding in history_target.findings] == ["secret.py"]


@pytest.mark.skipif(os.name == "nt", reason="Windows does not permit newline in filenames")
def test_newline_filename_scans_staged_and_history_without_phantom_paths(tmp_path: Path):
    root = _repo(tmp_path)
    filename = "bad\nname.txt"
    (root / filename).write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "--", filename)

    staged = git_scanning.scan_staged(root, _options(root), _rules(), _ignore())
    assert not staged.errors
    assert [(finding.path) for finding in staged.findings] == [filename]

    _commit(root, "add newline path")
    # Follow with a second commit removing the file so rev-list emits multiple
    # commits and tip trees no longer contain the newline path.
    (root / filename).unlink()
    (root / "clean.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    _git(root, "add", "-A")
    _commit(root, "remove newline path")
    history = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    assert history.scanned_files == 2
    assert len(history.findings) == 1
    assert history.findings[0].path == filename


@pytest.mark.skipif(os.name == "nt", reason="Windows does not permit newline in filenames")
@pytest.mark.parametrize("filename", ["\nlead.txt", "tail\n", "a\n\nb.txt"])
@pytest.mark.parametrize("deleted", [False, True])
def test_history_preserves_newline_boundary_paths_for_full_and_targeted_scans(
    tmp_path: Path, filename: str, deleted: bool
):
    root = _repo(tmp_path)
    target = root / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _commit(root, "add newline path")
    if deleted:
        target.unlink()
        _commit(root, "delete newline path")

    full = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    targeted = git_scanning.scan_history(root, _options(target), _rules(), _ignore())
    assert [finding.path for finding in full.findings] == [filename]
    assert [finding.path for finding in targeted.findings] == [filename]
    assert full.findings[0].fingerprint == targeted.findings[0].fingerprint


@pytest.mark.skipif(os.name == "nt", reason="Windows does not permit newline in filenames")
def test_history_keeps_coexisting_truncated_and_exact_newline_paths(tmp_path: Path):
    root = _repo(tmp_path)
    names = ("tail", "tail\n", "bad", "bad\nname.txt")
    for name in names:
        (root / name).write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _commit(root, "add similar paths")
    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    assert set(finding.path for finding in result.findings) == set(names)
    assert len(result.findings) == len(names)
    repeat = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    assert {finding.path: finding.fingerprint for finding in result.findings} == {
        finding.path: finding.fingerprint for finding in repeat.findings
    }


def test_history_ref_is_unambiguous_when_it_matches_a_path(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "main").write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    (root / "nested").mkdir()
    (root / "nested" / "secret.py").write_text(
        f"payload: {_secret()}\n", encoding="utf-8", newline="\n"
    )
    _commit(root, "add path collisions")
    _git(root, "branch", "nested")

    full = git_scanning.scan_history(root, _options(root), _rules(), _ignore(), ref="main")
    targeted = git_scanning.scan_history(root, _options(root / "main"), _rules(), _ignore(), ref="main")
    assert {finding.path for finding in full.findings} == {"main", "nested/secret.py"}
    assert [finding.path for finding in targeted.findings] == ["main"]

    with pytest.raises(ValueError, match="invalid history ref"):
        git_scanning.scan_history(root, _options(root), _rules(), _ignore(), ref="--bad")
    with pytest.raises(ValueError, match="invalid history ref"):
        git_scanning.scan_history(root, _options(root), _rules(), _ignore(), ref="no-such-ref")


def test_git_scope_handles_empty_dirs_and_rejects_outside_targets(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "tracked.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    _commit(root, "initial")
    empty_dir = root / "empty"
    empty_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("clean\n", encoding="utf-8", newline="\n")

    assert git_scanning.scan_staged(root, _options(empty_dir), _rules(), _ignore()).findings == []
    assert git_scanning.scan_history(root, _options(empty_dir), _rules(), _ignore()).findings == []
    with pytest.raises(ValueError, match="outside Git repository"):
        git_scanning.scan_staged(root, _options(outside), _rules(), _ignore())
    with pytest.raises(ValueError, match="outside Git repository"):
        git_scanning.scan_history(root, _options(outside), _rules(), _ignore())


def test_history_many_files_across_commits_remains_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _repo(tmp_path)
    for batch in range(4):
        for index in range(12):
            file_number = batch * 12 + index
            (root / f"file-{file_number}.txt").write_text(f"clean payload {file_number}\n")
        _commit(root, f"add batch {batch}")
    run_calls, popen_calls = _spy_git(monkeypatch)

    start = time.monotonic()
    result = git_scanning.scan_history(root, _options(root), _rules(), _ignore())
    elapsed = time.monotonic() - start

    assert not result.findings
    assert result.scanned_files == 48
    assert elapsed < 10
    assert sum(_git_subcommand(call).startswith("log ") for call in run_calls) == 0
    assert len(popen_calls) == 1


def test_doctor_reports_nonexecutable_managed_hook_and_install_restores_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    if os.name == "nt":
        pytest.skip("POSIX executable bits are unavailable")
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    assert _invoke_hook(["install"]) == 0
    hook.chmod(0o644)
    mode_before = hook.stat().st_mode
    with pytest.raises(SystemExit) as doctor_exit:
        cli.main(["doctor", str(root)])
    assert doctor_exit.value.code == 0
    assert "[WARN] Pre-commit hook: installed but not executable" in capsys.readouterr().out
    assert hook.stat().st_mode == mode_before

    git_env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    git_hook = _REAL_RUN(
        ["git", "-c", "core.fsmonitor=false", "hook", "run", "pre-commit"],
        cwd=root, env=git_env, capture_output=True, check=False,
    )
    hook_run_supported = (
        b"unknown subcommand" not in git_hook.stderr.lower()
        and b"not a git command" not in git_hook.stderr.lower()
    )
    if hook_run_supported:
        assert git_hook.returncode != 0

    assert _invoke_hook(["install"]) == 0
    assert os.access(hook, os.X_OK)
    if hook_run_supported:
        restored_hook = _REAL_RUN(
            ["git", "-c", "core.fsmonitor=false", "hook", "run", "pre-commit"],
            cwd=root, env=git_env, capture_output=True, check=False,
        )
        assert restored_hook.returncode == 0
    with pytest.raises(SystemExit) as doctor_exit:
        cli.main(["doctor", str(root)])
    assert doctor_exit.value.code == 0
    assert "[OK] Pre-commit hook: managed by Prompt-Recon" in capsys.readouterr().out


def test_modified_nonexecutable_managed_hook_keeps_protection_and_force_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    if os.name == "nt":
        pytest.skip("POSIX executable bits are unavailable")
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    hook = root / ".git" / "hooks" / "pre-commit"
    assert _invoke_hook(["install"]) == 0
    hook.write_bytes(hook.read_bytes() + b"# local edit\n")
    hook.chmod(0o644)
    edited = hook.read_bytes()
    assert _invoke_hook(["install"]) == 2
    assert hook.read_bytes() == edited
    assert _invoke_hook(["install", "--force"]) == 0
    backup = hook.with_name("pre-commit.bak")
    assert backup.read_bytes() == edited
    assert cli._managed_hook_status(hook.read_bytes()) == "intact"


def test_all_env_key_quote_combinations_scan_in_worktree_staged_history_and_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    root = _repo(tmp_path)
    (root / "base.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    _commit(root, "initial clean repository")
    keys = ("API_KEY", "SERVICE_API_KEY", "DB_PASSWORD", "PRIVATE_TOKEN")
    quotes = ("", '"', "'")
    lines = []
    for key in keys:
        for quote in quotes:
            value = "SyntheticCredential_" + key.lower() + "_1234"
            lines.append(f"{key}={quote}{value}{quote}")
    payload = "\n".join(lines) + "\n"

    (root / "history.env").write_text(payload, encoding="utf-8", newline="\n")
    _commit(root, "add historical environment credentials")
    (root / "staged.env").write_text(payload, encoding="utf-8", newline="\n")

    options = _options(root)
    rules = builtin_rules()
    ignores = _ignore()
    worktree = scan_worktree(options, rules, ignores)
    assert len(worktree.findings) == 24

    _git(root, "add", "staged.env")
    staged = git_scanning.scan_staged(root, options, rules, ignores)
    assert [(finding.path, finding.line) for finding in staged.findings] == [
        ("staged.env", line) for line in range(1, 13)
    ]

    history = git_scanning.scan_history(root, options, rules, ignores)
    assert [(finding.path, finding.line) for finding in history.findings] == [
        ("history.env", line) for line in range(1, 13)
    ]

    monkeypatch.chdir(root)
    assert _invoke_hook(["install"]) == 0
    hook_env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    hook_result = _REAL_RUN(
        ["git", "-c", "core.fsmonitor=false", "hook", "run", "pre-commit"],
        cwd=root,
        env=hook_env,
        capture_output=True,
        check=False,
    )
    assert hook_result.returncode == 1
    hook_output = hook_result.stdout + hook_result.stderr
    assert b"staged.env" in hook_output
    assert b"REDACTED" in hook_output
    secrets = ("SyntheticCredential_" + key.lower() + "_1234" for key in keys)
    assert all(secret.encode() not in hook_output for secret in secrets)


def test_embedded_quote_credentials_scan_in_all_entry_points_without_plaintext_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    root = _repo(tmp_path)
    apostrophe_value = "history's " + "credential" + "_A9B8" * 3
    escaped_value = 'staged \\"credential\\"' + "_C7D6" * 3
    history_payload = 'API_KEY="' + apostrophe_value + '"\n'
    staged_payload = 'CLIENT_SECRET="' + escaped_value + '"\n'
    (root / "history.env").write_text(history_payload, encoding="utf-8", newline="\n")
    _commit(root, "add embedded quote history credential")
    (root / "staged.env").write_text(staged_payload, encoding="utf-8", newline="\n")
    options = _options(root)
    rules = builtin_rules()
    ignores = _ignore()

    worktree = scan_worktree(options, rules, ignores)
    assert {finding.path for finding in worktree.findings} == {"history.env", "staged.env"}
    assert len(worktree.findings) == 2
    assert apostrophe_value not in " ".join(finding.redacted for finding in worktree.findings)
    assert escaped_value not in " ".join(finding.redacted for finding in worktree.findings)

    _git(root, "add", "staged.env")
    staged = git_scanning.scan_staged(root, options, rules, ignores)
    history = git_scanning.scan_history(root, options, rules, ignores)
    assert [(finding.path, finding.rule_id) for finding in staged.findings] == [("staged.env", "generic_secret")]
    assert [(finding.path, finding.rule_id) for finding in history.findings] == [("history.env", "generic_secret")]

    monkeypatch.chdir(root)
    assert _invoke_hook(["install"]) == 0
    hook_env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    hook_result = _REAL_RUN(
        ["git", "-c", "core.fsmonitor=false", "hook", "run", "pre-commit"],
        cwd=root,
        env=hook_env,
        capture_output=True,
        check=False,
    )
    hook_output = hook_result.stdout + hook_result.stderr
    assert hook_result.returncode == 1
    assert b"staged.env" in hook_output
    assert b"REDACTED" in hook_output
    assert apostrophe_value.encode() not in hook_output
    assert escaped_value.encode() not in hook_output


def test_nested_ignore_scopes_all_scan_modes_and_explicit_file(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "src" / "nested").mkdir(parents=True)
    (root / "src" / "other").mkdir()
    (root / "other").mkdir()
    (root / "src" / ".gitignore").write_text("nested/local.env\n", encoding="utf-8", newline="\n")
    for relative in ("src/nested/local.env", "src/other/local.env", "other/local.env", "local.env"):
        (root / relative).write_text(f"payload: {_secret()}\n", encoding="utf-8", newline="\n")
    _git(root, "add", "-f", "src/nested/local.env", "src/other/local.env", "other/local.env", "local.env", "src/.gitignore")
    _commit(root, "nested ignore scope")
    for relative in ("src/nested/local.env", "src/other/local.env", "other/local.env", "local.env"):
        (root / relative).write_text(f"payload: {_secret()}\nupdated\n", encoding="utf-8", newline="\n")
    _git(root, "add", "-f", "src/nested/local.env", "src/other/local.env", "other/local.env", "local.env")

    worktree_matcher = build_ignore_spec(root, (), ignore_file_texts=read_worktree_ignore_file_texts(root))
    expected = {"local.env", "other/local.env", "src/other/local.env"}
    options = _options(root)
    assert {finding.path for finding in scan_worktree(options, _rules(), worktree_matcher).findings} == expected
    sub_options = ScanOptions(root=root / "src", project_root=root)
    assert {finding.path for finding in scan_worktree(sub_options, _rules(), worktree_matcher).findings} == {"src/other/local.env"}
    explicit = scan_worktree(ScanOptions(root=root / "src/nested/local.env", project_root=root), _rules(), worktree_matcher)
    assert {finding.path for finding in explicit.findings} == {"src/nested/local.env"}

    staged_matcher = build_ignore_spec(
        root, (), ignore_file_texts=git_scanning.staged_ignore_file_texts(root)
    )
    assert {finding.path for finding in git_scanning.scan_staged(root, options, _rules(), staged_matcher).findings} == expected
    assert {finding.path for finding in git_scanning.scan_history(root, options, _rules(), worktree_matcher).findings} == expected

    # The staged ignore snapshot is read from the index, even after a worktree edit.
    (root / "src" / ".gitignore").write_text("*.env\n", encoding="utf-8", newline="\n")
    staged_matcher = build_ignore_spec(root, (), ignore_file_texts=git_scanning.staged_ignore_file_texts(root))
    assert {finding.path for finding in git_scanning.scan_staged(root, options, _rules(), staged_matcher).findings} == expected


def test_staged_nested_ignore_text_normalizes_bom_and_unicode(tmp_path: Path):
    root = _repo(tmp_path)
    nested = root / "資料"
    nested.mkdir()
    (root / ".gitignore").write_text("\ufeff根.env\r\n", encoding="utf-8", newline="")
    (root / ".promptignore").write_text("\ufeff根別名.env\r", encoding="utf-8", newline="")
    (nested / ".gitignore").write_text("\ufeff秘密.env\r\n", encoding="utf-8", newline="")
    (nested / ".promptignore").write_text("\ufeff別名.env\r", encoding="utf-8", newline="")
    _git(root, "add", ".")
    texts = git_scanning.staged_ignore_file_texts(root)
    assert texts == {
        ".gitignore": "根.env\n", ".promptignore": "根別名.env\n",
        "資料/.gitignore": "秘密.env\n", "資料/.promptignore": "別名.env\n",
    }

    (nested / ".gitignore").write_text("", encoding="utf-8", newline="\n")
    matcher = build_ignore_spec(root, (), ignore_file_texts=texts)
    assert matcher.match_file("根.env")
    assert matcher.match_file("根別名.env")
    assert matcher.match_file("資料/秘密.env")
    assert matcher.match_file("資料/別名.env")


def test_scoped_staged_and_history_ignore_unrelated_invalid_gitignore(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "src").mkdir()
    (root / "other" / "deep").mkdir(parents=True)
    (root / "src" / ".gitignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    (root / "other" / ".gitignore").write_text("skip.env\n", encoding="utf-8", newline="\n")
    (root / "other" / "deep" / ".gitignore").write_text("deep.env\n", encoding="utf-8", newline="\n")
    secret_line = "SERVICE_API_KEY=" + '"' + "ScopedGitSecret_" + "12345678" + '"\n'
    (root / "other" / "keep.env").write_text(secret_line, encoding="utf-8", newline="\n")
    (root / "other" / "skip.env").write_text(secret_line, encoding="utf-8", newline="\n")
    _git(root, "add", "-f", "src/.gitignore", "other/.gitignore", "other/deep/.gitignore", "other/keep.env", "other/skip.env")
    _commit(root, "add scoped git ignore fixtures")
    (root / "other" / "keep.env").write_text(secret_line + "v=2\n", encoding="utf-8", newline="\n")
    (root / "other" / "skip.env").write_text(secret_line + "v=2\n", encoding="utf-8", newline="\n")
    _git(root, "add", "-f", "other/keep.env", "other/skip.env")

    assert set(git_scanning.staged_ignore_file_texts(root, target_rel="other")) == {
        "other/.gitignore",
        "other/deep/.gitignore",
    }
    assert set(git_scanning.staged_ignore_file_texts(root, target_rel="other/keep.env")) == {
        "other/.gitignore",
    }

    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for mode_args in (["--staged"], ["--history", "--ref", "HEAD"]):
        scoped = _REAL_RUN(
            [sys.executable, "-m", "promptrecon", "scan", str(root / "other"), *mode_args, "--format", "json", "--output", "-"],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )
        assert scoped.returncode == 1, scoped.stderr
        assert [item["path"] for item in json.loads(scoped.stdout)["findings"]] == ["other/keep.env"]

        explicit = _REAL_RUN(
            [sys.executable, "-m", "promptrecon", "scan", str(root / "other" / "skip.env"), *mode_args, "--format", "json", "--output", "-"],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )
        assert explicit.returncode == 1, explicit.stderr
        assert [item["path"] for item in json.loads(explicit.stdout)["findings"]] == ["other/skip.env"]

    full_staged = _REAL_RUN(
        [sys.executable, "-m", "promptrecon", "scan", str(root), "--staged"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
    )
    assert full_staged.returncode == 2


def test_layered_ignore_prunes_nested_texts_top_down_and_allows_reinclusion(tmp_path: Path):
    from promptrecon.core import LayeredIgnoreMatcher

    matcher = LayeredIgnoreMatcher(
        (),
        {
            ".promptignore": "bad/\n",
            "bad/.promptignore": "[z-a]\n",
            "bad/deep/nested/.promptignore": "[z-a]\n",
            "outer/.gitignore": "inner/\n",
            "outer/inner/.promptignore": "[z-a]\n",
        },
    )
    assert set(matcher.loaded_texts) == {".promptignore", "outer/.gitignore"}
    assert matcher.match_file("bad/file.env")
    assert matcher.match_file("bad/deep/nested/file.env")
    assert matcher.match_file("outer/inner/file.env")

    reincluded = LayeredIgnoreMatcher(
        (),
        {
            ".gitignore": "bad/\n",
            ".promptignore": "!bad/\n",
            "bad/.promptignore": "*.env\n!keep.env\n",
        },
    )
    assert "bad/.promptignore" in reincluded.loaded_texts
    assert reincluded.match_file("bad/other.env")
    assert not reincluded.match_file("bad/keep.env")

    root = _repo(tmp_path)
    (root / "bad" / "deep").mkdir(parents=True)
    (root / "src").mkdir()
    (root / ".promptignore").write_text("bad/\n", encoding="utf-8", newline="\n")
    (root / "bad" / ".promptignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    (root / "bad" / "deep" / ".promptignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    secret_line = "SERVICE_API_KEY=" + '"' + "StagedPruneSecret_" + "12345678" + '"\n'
    (root / "src" / "test.env").write_text(secret_line, encoding="utf-8", newline="\n")
    _git(root, "add", "-f", ".promptignore", "bad/.promptignore", "bad/deep/.promptignore", "src/test.env")

    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for cli_args in (
        ["scan", str(root), "--format", "json", "--output", "-"],
        ["scan", str(root), "--staged", "--format", "json", "--output", "-"],
        ["scan", str(root / "src"), "--staged", "--format", "json", "--output", "-"],
        ["scan", str(root / "src" / "test.env"), "--staged", "--format", "json", "--output", "-"],
    ):
        proc = _REAL_RUN(
            [sys.executable, "-m", "promptrecon", *cli_args],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )
        assert proc.returncode == 1, (cli_args, proc.stderr)
        assert [item["path"] for item in json.loads(proc.stdout)["findings"]] == ["src/test.env"]

    doctor = _REAL_RUN(
        [sys.executable, "-m", "promptrecon", "doctor", str(root)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
    )
    assert doctor.returncode == 0, doctor.stderr


def test_staged_ignore_file_reader_keeps_one_listing_and_one_batch_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    calls: list[str] = []
    monkeypatch.setattr(git_scanning, "_git", lambda root, *args: calls.append("ls-files") or b"")
    monkeypatch.setattr(git_scanning, "_batch_read_blobs", lambda root, object_ids: calls.append("batch") or {})

    assert git_scanning.staged_ignore_file_texts(tmp_path) == {}
    assert calls == ["ls-files", "batch"]


def test_oversized_binary_vs_text_blobs_match_worktree_unverified_counts(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "image.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00" + b"\x00" * 2048)
    (root / "large.txt").write_text("plain text line\n" * 200, encoding="utf-8", newline="\n")
    _git(root, "add", "image.bin", "large.txt")

    options = ScanOptions(root=root, max_file_size=1024, project_root=root)
    ignore = build_ignore_spec(root, ())
    rules = builtin_rules()

    worktree_result = scan_worktree(options, rules, ignore)
    staged_result = git_scanning.scan_staged(root, options, rules, ignore)
    _commit(root, "add oversized binary and text files")
    history_result = git_scanning.scan_history(root, options, rules, ignore)

    assert worktree_result.unverified_files == 1
    assert staged_result.unverified_files == 1
    assert history_result.unverified_files == 1
    assert staged_result.skipped_files == 2
    assert history_result.skipped_files == 2
