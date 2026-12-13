"""In-process coverage for the command surface and defensive error paths."""

from __future__ import annotations

import io
import json
import runpy
import subprocess
from importlib import resources
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

import promptrecon
import promptrecon.cli as cli
import promptrecon.git as git_module
import promptrecon.rules.loader as loader
from promptrecon.models import Finding, ScanResult, Severity
from promptrecon.reporters import render_report


def invoke(argv: list[str]) -> int:
    """Run the real CLI parser and return its process exit code."""
    with pytest.raises(SystemExit) as raised:
        cli.main(argv)
    return int(raised.value.code or 0)


def credential_line() -> str:
    value = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"  # promptrecon: allow
    return f'api_key = "{value}"\n'


def init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "Coverage Test"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "coverage@example.invalid"], cwd=path, check=True)


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=path, check=True, capture_output=True)


def test_package_version_and_rule_catalog_resources() -> None:
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert promptrecon.__version__ == project["version"] == "1.1.1"
    rule_resources = resources.files("promptrecon.rules")
    for name in ("providers.toml", "generic.toml"):
        assert rule_resources.joinpath(name).is_file()
        assert rule_resources.joinpath(name).read_text(encoding="utf-8")


def test_cli_scan_modes_formats_and_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "sample.py"
    source.write_text(credential_line(), encoding="utf-8")

    assert invoke(["scan", str(source)]) == 1
    assert "sample.py" in capsys.readouterr().out
    assert invoke(["scan", str(source), "--quiet"]) == 1
    quiet_output = capsys.readouterr().out
    assert "Scanned " not in quiet_output
    assert "sample.py" in quiet_output
    assert invoke(["scan", str(source), "--verbose"]) == 1
    verbose = capsys.readouterr()
    assert "Target:" in verbose.err and "Active rules:" in verbose.err

    assert invoke(["scan", str(source), "--min-severity", "critical"]) == 1
    capsys.readouterr()
    safe = tmp_path / "safe.py"
    safe.write_text("value = 1\n", encoding="utf-8")
    assert invoke(["scan", str(safe), "--fail-on", "critical"]) == 0
    capsys.readouterr()
    assert invoke(["scan", str(source), "--fail-on", "high"]) == 1
    capsys.readouterr()

    for fmt in ("json", "jsonl", "csv", "markdown", "sarif"):
        destination = tmp_path / f"report-{fmt}.txt"
        assert invoke(["scan", str(source), "--format", fmt, "--output", str(destination)]) == 1
        assert destination.read_text(encoding="utf-8")
        capsys.readouterr()

    for legacy, suffix in (("--jsonl", "jsonl"), ("--csv", "csv"), ("--md", "markdown")):
        destination = tmp_path / f"legacy-{suffix}.txt"
        assert invoke(["scan", str(source), legacy, str(destination)]) == 1
        assert destination.read_text(encoding="utf-8")
        capsys.readouterr()

    assert invoke(["scan", str(source), "--jsonl", str(tmp_path / "bad.jsonl"), "--format", "json"]) == 2
    assert "legacy output flags cannot be combined" in capsys.readouterr().err
    assert invoke(["scan", str(tmp_path / "missing")]) == 2
    assert "scan target does not exist" in capsys.readouterr().err


def test_cli_scan_staged_history_warning_and_unreadable_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    init_git_repo(repo)
    monkeypatch.chdir(repo)
    source = repo / "staged.py"
    source.write_text(credential_line(), encoding="utf-8")
    git(repo, "add", "staged.py")
    assert invoke(["scan", "--staged"]) == 1
    assert "staged.py" in capsys.readouterr().out
    git(repo, "commit", "-m", "add secret fixture")
    source.write_text("value = 1\n", encoding="utf-8")
    assert invoke(["scan", "--history"]) == 1
    assert "history" in capsys.readouterr().out

    with pytest.warns(UserWarning, match="--rules-dir executes Python"):
        assert invoke(["scan", str(source), "--rules-dir", str(tmp_path / "rules")]) == 0
    capsys.readouterr()

    unreadable = repo / "unreadable.py"
    unreadable.write_text("value = 1\n", encoding="utf-8")
    unreadable.chmod(0)
    try:
        try:
            unreadable.read_bytes()
        except PermissionError:
            pass
        else:
            pytest.skip("chmod 000 remains readable for this user")
        assert invoke(["scan", str(unreadable)]) == 2
        assert "cannot read unreadable.py" in capsys.readouterr().err
    finally:
        unreadable.chmod(0o600)


def test_cli_baseline_lifecycle_force_and_missing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    active = target / "active.py"
    active.write_text(credential_line(), encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    monkeypatch.chdir(tmp_path)

    assert invoke(["baseline", "create", str(target), "--baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert invoke(["baseline", "create", str(target), "--baseline", str(baseline)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert invoke(["baseline", "create", str(target), "--baseline", str(baseline), "--force"]) == 0
    capsys.readouterr()

    assert invoke(["baseline", "update", str(target), "--baseline", str(baseline)]) == 0
    assert "Updated baseline" in capsys.readouterr().out
    added = target / "added.py"
    added.write_text(credential_line(), encoding="utf-8")
    assert invoke(["baseline", "audit", str(target), "--baseline", str(baseline)]) == 1
    assert "new=1" in capsys.readouterr().out
    assert invoke(["baseline", "diff", str(target), "--baseline", str(baseline)]) == 0
    diff_output = capsys.readouterr().out
    assert "+ " in diff_output and "= " in diff_output

    active.unlink()
    assert invoke(["baseline", "prune", str(target), "--baseline", str(baseline)]) == 0
    assert "Pruned" in capsys.readouterr().out
    assert invoke(["baseline", "audit", str(target), "--baseline", str(tmp_path / "absent.json")]) == 2
    assert "baseline does not exist" in capsys.readouterr().err


def test_cli_hook_install_run_uninstall_and_third_party_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    init_git_repo(repo)
    monkeypatch.chdir(repo)
    hook = repo / ".git" / "hooks" / "pre-commit"

    assert invoke(["hook", "install"]) == 0
    capsys.readouterr()
    clean = repo / "clean.py"
    clean.write_text("value = 1\n", encoding="utf-8")
    git(repo, "add", "clean.py")
    assert invoke(["hook", "run"]) == 0
    capsys.readouterr()
    secret = repo / "secret.py"
    secret.write_text(credential_line(), encoding="utf-8")
    git(repo, "add", "secret.py")
    assert invoke(["hook", "run"]) == 1
    assert "[BLOCKED]" in capsys.readouterr().out
    assert invoke(["hook", "uninstall"]) == 0
    capsys.readouterr()
    assert invoke(["hook", "uninstall"]) == 2
    assert "no Prompt-Recon managed hook" in capsys.readouterr().err

    hook.write_text("#!/bin/sh\necho third-party\n", encoding="utf-8")
    assert invoke(["hook", "install"]) == 2
    assert "existing hook was not installed" in capsys.readouterr().err
    assert invoke(["hook", "install", "--force"]) == 0
    assert "# Managed by Prompt-Recon" in hook.read_text(encoding="utf-8")
    capsys.readouterr()


def test_cli_init_doctor_and_rules_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".promptrecon.toml"
    assert invoke(["init", str(tmp_path)]) == 0
    assert config.is_file()
    capsys.readouterr()
    assert invoke(["init", str(tmp_path)]) == 2
    capsys.readouterr()
    assert invoke(["init", str(tmp_path), "--force"]) == 0
    capsys.readouterr()

    assert invoke(["doctor", str(tmp_path)]) == 0
    doctor_output = capsys.readouterr().out
    assert "Config" in doctor_output and "valid" in doctor_output
    assert invoke(["rules", "list"]) == 0
    assert "ID" in capsys.readouterr().out
    assert invoke(["rules", "list", "--format", "json"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), list)

    config.write_text("[scan]\ndisable_rules = ['generic_secret']\n", encoding="utf-8")
    assert invoke(["rules", "list", "--config", str(config), "--format", "json"]) == 0
    rule_rows = json.loads(capsys.readouterr().out)
    assert any(row["id"] == "generic_secret" and not row["enabled"] for row in rule_rows)


def test_cli_doctor_repository_hooks_git_and_invalid_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    init_git_repo(repo)
    monkeypatch.chdir(repo)
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\n# Managed by Prompt-Recon\n", encoding="utf-8")
    assert invoke(["doctor", str(repo)]) == 0
    assert "managed by Prompt-Recon" in capsys.readouterr().out
    hook.write_text("#!/bin/sh\necho other\n", encoding="utf-8")
    assert invoke(["doctor", str(repo)]) == 0
    assert "third-party hook found" in capsys.readouterr().out

    outside = tmp_path / "outside"
    outside.mkdir()
    assert invoke(["doctor", str(outside)]) == 0
    assert "not inside a Git repository" in capsys.readouterr().out
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    assert invoke(["doctor", str(outside)]) == 0
    no_git = capsys.readouterr().out
    assert "Git: executable not found" in no_git and "cannot check without Git" in no_git

    monkeypatch.setattr(cli.shutil, "which", lambda _name: "/usr/bin/git")
    bad_config = outside / ".promptrecon.toml"
    bad_config.write_text("not = [valid", encoding="utf-8")
    assert invoke(["doctor", str(outside)]) == 2
    assert "Config" in capsys.readouterr().out
    bad_config.unlink()
    bad_baseline = outside / ".promptrecon.baseline.json"
    bad_baseline.write_text("not-json", encoding="utf-8")
    assert invoke(["doctor", str(outside)]) == 2
    assert "Baseline" in capsys.readouterr().out
    bad_baseline.unlink()
    assert invoke(["doctor", str(outside), "--baseline", str(outside / "missing.json")]) == 0
    assert "explicitly configured file does not exist" in capsys.readouterr().out
    assert invoke(["doctor", str(outside / "missing")]) == 2
    assert "does not exist" in capsys.readouterr().out


def test_cli_patch_preview_apply_and_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "settings.py"
    value = "patch-fixture-" + "a" * 20
    source.write_text(f'TOKEN = "{value}"\n', encoding="utf-8")
    assert invoke(["patch", str(source), "--line", "1", "--env-var", "TOKEN"]) == 0
    preview = capsys.readouterr().out
    assert "os.environ" in preview
    assert value not in preview
    assert invoke(["patch", str(source), "--line", "1", "--env-var", "TOKEN", "--apply"]) == 0
    assert 'os.environ["TOKEN"]' in source.read_text(encoding="utf-8")
    capsys.readouterr()
    assert invoke(["patch", str(tmp_path / "missing.py")]) == 2
    assert "not a regular file" in capsys.readouterr().err


def test_git_errors_empty_scans_and_cat_file_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(git_module.GitError):
        git_module.repo_root(tmp_path)

    with pytest.raises(git_module.GitError, match="unexpected end of git cat-file output"):
        git_module._read_exact(io.BytesIO(b"short"), 10)

    repo = tmp_path / "empty-repo"
    init_git_repo(repo)
    from promptrecon.core import build_ignore_spec
    from promptrecon.models import ScanOptions
    from promptrecon.rules.defaults import builtin_rules

    options = ScanOptions(repo)
    ignore = build_ignore_spec(repo, ())
    assert git_module.scan_staged(repo, options, builtin_rules(), ignore).scanned_files == 0
    assert git_module.scan_history(repo, options, builtin_rules(), ignore).scanned_files == 0

    class FakeProcess:
        def __init__(self, output: bytes) -> None:
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(output)
            self.stderr = io.BytesIO()

        def poll(self) -> int | None:
            return None

        def kill(self) -> None:
            return None

        def wait(self) -> int:
            return 0

    for response, message in (
        (b"bad-header\n", "unexpected git cat-file header"),
        (b"abc missing\n", "could not resolve object"),
        (b"abc blob nope\n", "invalid git cat-file object size"),
        (b"abc blob -1\n", "invalid git cat-file object size"),
    ):
        monkeypatch.setattr(git_module.subprocess, "Popen", lambda *args, _response=response, **kwargs: FakeProcess(_response))
        with pytest.raises(git_module.GitError, match=message):
            git_module._stream_cat_file(repo, ["object"], lambda *_values: None)


def test_loader_catalog_validation_and_packaged_rule_loading(tmp_path: Path) -> None:
    class Catalog:
        name = "fixture.toml"

        def __init__(self, body: str) -> None:
            self.body = body

        def read_text(self, *, encoding: str) -> str:
            assert encoding == "utf-8"
            return self.body

    with pytest.raises(RuntimeError, match="cannot load built-in rule catalog"):
        loader._rules_from_catalog(Catalog("broken = ["))
    with pytest.raises(RuntimeError, match="must be an array"):
        loader._rules_from_catalog(Catalog('rule = "not an array"'))
    with pytest.raises(RuntimeError, match="expected a table"):
        loader._rules_from_catalog(Catalog('rule = ["not a table"]'))
    for body, message in (
        ('[[rule]]\nid="x"\ndescription="x"\npattern="x"\nseverity="low"\nsecret_group=true', "secret_group must be an integer"),
        ('[[rule]]\nid="x"\ndescription="x"\npattern="["\nseverity="low"', "unterminated character set"),
        ('[[rule]]\nid="x"\ndescription="x"\npattern="x"\nseverity="invalid"', "invalid built-in rule"),
    ):
        with pytest.raises(RuntimeError, match=message):
            loader._rules_from_catalog(Catalog(body))
    assert loader.load_builtin_rules()


def test_reporter_errors_stdout_files_and_markdown_error_section(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    finding = Finding("sample_rule", "sample.py", 2, Severity.HIGH, 0.9, "[REDACTED]", "f" * 64)
    result = ScanResult(findings=[finding], errors=["cannot read unreadable.py"])
    with pytest.raises(ValueError, match="--output is required"):
        render_report(result, "json", None)
    with pytest.raises(ValueError, match="unsupported report format"):
        render_report(result, "unknown", "-")
    capsys.readouterr()
    render_report(result, "json", "-")
    stdout = capsys.readouterr()
    assert '"sample_rule"' in stdout.out
    assert "Prompt-Recon error: cannot read unreadable.py" in stdout.err
    destination = tmp_path / "report.json"
    render_report(result, "json", str(destination))
    assert json.loads(destination.read_text(encoding="utf-8"))["summary"]["errors"] == 1
    markdown = tmp_path / "report.md"
    render_report(result, "markdown", str(markdown))
    assert "## Errors" in markdown.read_text(encoding="utf-8")


def test_python_module_entrypoints_call_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str] | None] = []
    monkeypatch.setattr(cli, "main", lambda argv=None: calls.append(argv))
    runpy.run_module("promptrecon", run_name="__main__", alter_sys=True)
    assert calls == [None]

    calls.clear()
    runpy.run_module("promptrecon.hooks.pre_commit", run_name="__main__", alter_sys=True)
    assert calls == [["hook", "run"]]
