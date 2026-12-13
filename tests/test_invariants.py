from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from promptrecon.baseline import BaselineScope, write_baseline_entries
from promptrecon.context import resolve_scan_context
from promptrecon.core import build_ignore_spec, fingerprint, scan_worktree
from promptrecon.git import scan_history, scan_staged
from promptrecon.models import Finding, ScanOptions, ScanResult, Severity
from promptrecon.remediation import apply_python_patch, plan_python_patch
from promptrecon.reporters import format_json, render_report
from promptrecon.rules.defaults import builtin_rules


def _git_env(home: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    system_config = home / "gitconfig-system"
    global_config = home / "gitconfig-global"
    system_config.write_text("", encoding="utf-8", newline="\n")
    global_config.write_text("", encoding="utf-8", newline="\n")
    return {
        **os.environ,
        "GIT_CONFIG_GLOBAL": str(global_config),
        "GIT_CONFIG_SYSTEM": str(system_config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Invariant Test",
        "GIT_AUTHOR_EMAIL": "invariant@example.invalid",
        "GIT_COMMITTER_NAME": "Invariant Test",
        "GIT_COMMITTER_EMAIL": "invariant@example.invalid",
    }


def _git(path: Path, env: dict[str, str], *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=path, env=env, check=True, capture_output=True, text=True, encoding="utf-8"
    )
    return result.stdout.strip()


def _run(path: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "promptrecon", *args],
        cwd=path,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _finding(path: str, secret: str) -> Finding:
    return Finding("generic-credential", path, 1, Severity.HIGH, 1.0, "[REDACTED value]", fingerprint("generic-credential", path, secret))


@pytest.mark.parametrize("fmt", ["console", "json", "jsonl", "csv", "markdown", "sarif"])
def test_scans_never_modify_source_files_across_states(tmp_path: Path, fmt: str) -> None:
    project = tmp_path / "project"
    project.mkdir()
    raw_secret = "".join(("sk-", "proj-", "test" * 12))
    files = {
        "clean.py": "answer = 42\n",
        "finding.py": f'api_key = "{raw_secret}"\n',  # promptrecon: allow
        "suppressed.py": f'api_key = "{raw_secret[::-1]}"\n',  # promptrecon: allow
        "ignored.py": f'api_key = "{raw_secret[::-1]}"\n',  # promptrecon: allow
        "empty.py": "",
        ".promptignore": "ignored.py\n",
    }
    for name, content in files.items():
        (project / name).write_text(content, encoding="utf-8", newline="\n")
    scan = scan_worktree(
        ScanOptions(project, project_root=project),
        builtin_rules(),
        build_ignore_spec(project, ()),
    )
    suppressed_finding = next(item for item in scan.findings if item.path == "suppressed.py")
    (project / ".promptrecon.baseline.json").write_text(
        json.dumps({"version": 1, "entries": [suppressed_finding.fingerprint]}) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    snapshots = {path.name: path.read_bytes() for path in project.iterdir() if path.is_file()}
    report = tmp_path / f"report.{fmt}"
    args = ["scan", str(project), "--format", fmt]
    args += ["--baseline", str(project / ".promptrecon.baseline.json")]
    if fmt != "console":
        args += ["--output", str(report)]
    result = _run(project, *args)
    assert result.returncode in (0, 1)
    assert {path.name: path.read_bytes() for path in project.iterdir() if path.is_file()} == snapshots


@pytest.mark.parametrize("scope", ["subdirectory", "single-file", "staged", "history"])
@pytest.mark.parametrize("action", ["prune", "update", "audit"])
def test_partial_baseline_operations_preserve_out_of_scope(
    tmp_path: Path, scope: str, action: str
) -> None:
    project = tmp_path / "repo"
    sub = project / "sub"
    sub.mkdir(parents=True)
    env = _git_env(tmp_path / "git-home")
    _git(project, env, "init", "-q")
    inside_secret = "".join(("inside-", "value-", "A7b9" * 6))
    outside_secret = "".join(("outside-", "value-", "C4d8" * 6))
    (sub / "service.py").write_text(f'api_key = "{inside_secret}"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    (project / "outside.py").write_text(f'api_key = "{outside_secret}"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    _git(project, env, "add", ".")
    _git(project, env, "commit", "-qm", "seed")
    _git(project, env, "branch", "baseline-ref")
    initial_scan = scan_worktree(
        ScanOptions(project, project_root=project),
        builtin_rules(),
        build_ignore_spec(project, ()),
    )
    entries = {item.fingerprint for item in initial_scan.findings}
    baseline = project / ".promptrecon.baseline.json"
    write_baseline_entries(baseline, entries, force=True, scope=BaselineScope("worktree", "."))
    before = baseline.read_bytes()
    target = str(sub if scope == "subdirectory" else sub / "service.py" if scope == "single-file" else project)
    mode = ["--staged"] if scope == "staged" else ["--history", "--ref", "baseline-ref"] if scope == "history" else []
    result = _run(project, "baseline", action, target, *mode, env=env)
    after_entries = set(json.loads(baseline.read_text(encoding="utf-8"))["entries"])
    outside_fp = next(item.fingerprint for item in initial_scan.findings if item.path == "outside.py")
    if action == "prune":
        assert result.returncode == 2
        assert baseline.read_bytes() == before
    else:
        assert outside_fp in after_entries
        if action == "audit":
            assert "out_of_scope=" in result.stdout
            assert "new=0" in result.stdout


@pytest.mark.parametrize("git_project", [False, True], ids=["marker-project", "git-project"])
def test_scan_context_paths_and_fingerprints_match_all_scan_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, git_project: bool
) -> None:
    project = tmp_path / "project"
    sub = project / "sub"
    sub.mkdir(parents=True)
    env = _git_env(tmp_path / "git-home")
    for key in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"):
        monkeypatch.setenv(key, env[key])
    if git_project:
        _git(project, env, "init", "-q")
    else:
        (project / ".promptrecon.toml").write_text("[scan]\n", encoding="utf-8", newline="\n")
    value = "".join(("path-", "stable-", "E5f1" * 6))
    source = sub / "service.py"
    source.write_text(f'api_key = "{value}"\n', encoding="utf-8", newline="\n")
    if git_project:
        _git(project, env, "add", ".")
        _git(project, env, "commit", "-qm", "seed")
        _git(project, env, "branch", "scan-ref")
        source.write_text(f'api_key = "{value}"  # staged update\n', encoding="utf-8", newline="\n")
    rules = builtin_rules()
    ignore = build_ignore_spec(project, ())
    targets = [project, sub, source]
    found = []
    for target in targets:
        context = resolve_scan_context(target)
        result = scan_worktree(
            ScanOptions(context.target, project_root=context.project_root), rules, ignore
        )
        found.append(next(item for item in result.findings if item.path == "sub/service.py"))
    assert {(item.path, item.fingerprint) for item in found} == {
        ("sub/service.py", found[0].fingerprint)
    }
    if git_project:
        _git(project, env, "add", ".")
        staged_context = resolve_scan_context(project, staged=True)
        staged_options = ScanOptions(project, source="staged", project_root=project)
        staged_result = scan_staged(project, staged_options, rules, ignore)
        history_context = resolve_scan_context(project, history=True, ref="scan-ref")
        history_options = ScanOptions(project, source="history", project_root=project)
        history_result = scan_history(project, history_options, rules, ignore, ref="scan-ref")
        assert staged_context.relative_target == history_context.relative_target == "."
        found.extend(
            next(item for item in result.findings if item.path == "sub/service.py")
            for result in (staged_result, history_result)
        )
        assert len({(item.path, item.fingerprint) for item in found}) == 1


@pytest.mark.parametrize(
    ("label", "source", "line"),
    [
        ("module", 'api_key = "value"\n', 1),
        ("function", 'def load():\n    api_key = "value"\n    return api_key\n', 2),
        ("async-function", 'async def load():\n    api_key = "value"\n    return api_key\n', 2),
        ("class", 'class Config:\n    api_key = "value"\n', 2),
        ("nested", 'def outer():\n    def inner():\n        api_key = "value"\n        return api_key\n    return inner()\n', 3),
        ("early-called", 'def read():\n    return api_key\napi_key = "value"\nimport os\n', 3),
    ],
)
def test_remediation_is_runnable_and_refuses_concurrent_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, label: str, source: str, line: int
) -> None:
    path = tmp_path / f"{label}.py"
    path.write_text(source, encoding="utf-8", newline="\n")
    preview = plan_python_patch(path, line=line)
    monkeypatch.setenv("SECURE_PROMPT_KEY", "runtime-test-value")
    namespace: dict[str, object] = {}
    exec(compile(preview.patched_text, str(path), "exec"), namespace)
    if label == "function":
        assert namespace["load"]() == "runtime-test-value"  # type: ignore[operator]
    elif label == "async-function":
        import asyncio

        assert asyncio.run(namespace["load"]()) == "runtime-test-value"  # type: ignore[operator]
    elif label == "nested":
        assert namespace["outer"]() == "runtime-test-value"  # type: ignore[operator]
    elif label == "early-called":
        assert namespace["read"]() == "runtime-test-value"  # type: ignore[operator]
    elif label == "module":
        assert namespace["api_key"] == "runtime-test-value"
    elif label == "class":
        config_class = namespace["Config"]
        assert config_class.api_key == "runtime-test-value"  # type: ignore[attr-defined]
    else:
        assert "import os" in preview.patched_text
    path.write_text(source + "# concurrent edit\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="changed since patch preview"):
        apply_python_patch(preview)
    assert path.read_text(encoding="utf-8").endswith("# concurrent edit\n")


def test_cli_context_is_consistent_in_linked_worktree(tmp_path: Path) -> None:
    main = tmp_path / "main"
    main.mkdir()
    env = _git_env(tmp_path / "git-home")
    _git(main, env, "init", "-q")
    (main / ".promptrecon.toml").write_text("[scan]\n", encoding="utf-8", newline="\n")
    (main / "sub").mkdir()
    (main / "sub" / "service.py").write_text("answer = 1\n", encoding="utf-8", newline="\n")
    _git(main, env, "add", ".")
    _git(main, env, "commit", "-qm", "seed")
    linked = tmp_path / "linked"
    _git(main, env, "worktree", "add", "-qb", "linked", str(linked))
    commands = [
        _run(linked, "scan", "sub", "--verbose", env=env),
        _run(linked, "baseline", "create", ".", env=env),
        _run(linked, "baseline", "audit", ".", env=env),
        _run(linked, "doctor", "sub", env=env),
        _run(linked, "hook", "run", env=env),
    ]
    assert all(command.returncode == 0 for command in commands)
    assert str(linked / ".promptrecon.toml") in commands[0].stderr
    assert str(linked / ".promptrecon.toml") in commands[3].stdout
    assert (linked / ".promptrecon.baseline.json").is_file()
    assert not (main / ".promptrecon.baseline.json").exists()
    assert resolve_scan_context(linked / "sub").project_root == linked.resolve()


@pytest.mark.parametrize("fmt", ["console", "json", "jsonl", "csv", "markdown", "sarif"])
def test_report_formats_and_patch_preview_do_not_emit_raw_secret(
    tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    raw_secret = "".join(("tok_", "demo" * 6))
    finding = _finding("sample.py", raw_secret)
    result = ScanResult(findings=[finding], scanned_files=1)
    output = tmp_path / f"report.{fmt}"
    render_report(result, fmt, str(output) if fmt != "console" else None)
    if fmt == "console":
        rendered = capsys.readouterr().out
        assert raw_secret not in rendered
    else:
        rendered = output.read_text(encoding="utf-8")
        assert raw_secret not in rendered
    source = tmp_path / "patch.py"
    source.write_text(f'api_key = "{raw_secret}"  # {raw_secret}\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    preview = plan_python_patch(source, line=1)
    assert raw_secret not in preview.diff_preview


@pytest.mark.parametrize("fmt", ["json", "jsonl", "csv", "markdown", "sarif"])
def test_report_output_is_idempotent_but_protects_project_files(tmp_path: Path, fmt: str) -> None:
    project = tmp_path / "project"
    project.mkdir()
    result = ScanResult(findings=[_finding("sample.py", "fixture-value")], scanned_files=1)
    report_path = project / f"report.{fmt}"
    render_report(result, fmt, str(report_path))
    render_report(
        result,
        fmt,
        str(report_path),
        protected_roots=(project,),
        protected_paths=(report_path,),
    )
    assert report_path.is_file()

    arbitrary = project / "notes.txt"
    arbitrary.write_text("keep this file\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="protected input/state"):
        render_report(result, fmt, str(arbitrary), protected_roots=(project,))
    assert arbitrary.read_text(encoding="utf-8") == "keep this file\n"

    input_file = project / "source.py"
    input_file.write_text("answer = 1\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="protected input/state"):
        render_report(result, fmt, str(input_file), always_protected_paths=(input_file,))
    with pytest.raises(ValueError, match="directory"):
        render_report(result, fmt, str(project))
    protected_git = project / ".git"
    protected_git.mkdir()
    with pytest.raises(ValueError, match=".git directory"):
        render_report(result, fmt, str(protected_git / "report.json"))

    legacy = project / "legacy.json"
    legacy.write_text(format_json(result), encoding="utf-8", newline="\n")
    render_report(
        result,
        "json",
        str(legacy),
        protected_roots=(project,),
        protected_paths=(legacy,),
    )


@pytest.mark.parametrize(
    ("fmt", "suffix"),
    [("json", ".json"), ("jsonl", ".jsonl"), ("csv", ".csv"), ("markdown", ".md"), ("sarif", ".sarif")],
)
@pytest.mark.parametrize("finding_count", [0, 1, 2])
def test_cli_report_idempotency_matrix(tmp_path: Path, fmt: str, suffix: str, finding_count: int) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "canary_rule"\ndescription = "test canary"\n'
        'pattern = "CANARY-[0-9]{8}"\nseverity = "high"\n',
        encoding="utf-8",
        newline="\n",
    )
    for index in range(finding_count):
        (project / f"sample-{index}.py").write_text(
            f'value = "CANARY-{index:08d}"\n', encoding="utf-8", newline="\n"
        )
    output = project / f"report{suffix}"

    first = _run(project, "scan", ".", "--format", fmt, "--output", str(output))
    second = _run(project, "scan", ".", "--format", fmt, "--output", str(output))

    expected = 1 if finding_count else 0
    assert first.returncode == expected, first.stderr
    assert second.returncode == expected, second.stderr
    assert output.is_file()
