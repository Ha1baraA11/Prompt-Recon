from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pathspec
import pytest

import promptrecon.git as git_scanning
from promptrecon import cli
from promptrecon.baseline import Baseline
from promptrecon.core import scan_worktree
from promptrecon.models import Rule, ScanOptions, Severity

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
