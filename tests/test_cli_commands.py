from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from promptrecon import __version__, cli
from promptrecon.baseline import write_baseline_entries
from promptrecon.config import load_config
from promptrecon.models import Finding, ScanResult, Severity
from promptrecon.reporters import render_report
from promptrecon.rules.defaults import builtin_rules


def _run(*arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "promptrecon", *arguments],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True)
    environment = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    subprocess.run(["git", "init"], cwd=path, check=True, capture_output=True, env=environment)


def _severity_config(path: Path) -> Path:
    config = path / ".promptrecon.toml"
    config.write_text(
        '[[rule]]\n'
        'id = "low_marker"\n'
        'description = "Low marker"\n'
        'pattern = "LOWMARK-[A-Z]{8}"\n'
        'severity = "low"\n'
        '\n'
        '[[rule]]\n'
        'id = "high_marker"\n'
        'description = "High marker"\n'
        'pattern = "HIGHMARK-[A-Z]{8}"\n'
        'severity = "high"\n',
        encoding="utf-8",
    )
    return config


def test_top_level_version_flag():
    result = _run("--version")

    assert result.returncode == 0
    assert result.stdout.strip() == f"promptrecon {__version__}"


@pytest.mark.parametrize(
    "arguments",
    [
        ("scan", ".", "--config"),
        ("doctor", ".", "--config"),
        ("rules", "list", "--config"),
        ("baseline", "create", ".", "--config"),
    ],
)
def test_commands_reject_missing_explicit_config(tmp_path: Path, arguments: tuple[str, ...]):
    missing = tmp_path / "missing.toml"
    result = _run(*arguments, str(missing), cwd=tmp_path)
    assert result.returncode == 2
    assert str(missing) in (result.stdout + result.stderr)
    if arguments[0] == "doctor":
        assert "[ERROR] Config" in result.stdout


def test_scan_rejects_missing_explicit_baseline(tmp_path: Path):
    missing = tmp_path / "missing.json"
    result = _run("scan", ".", "--baseline", str(missing), cwd=tmp_path)
    assert result.returncode == 2
    assert f"baseline does not exist: {missing}" in result.stderr


def test_baseline_staged_and_history_are_mutually_exclusive(tmp_path: Path):
    result = _run("baseline", "audit", str(tmp_path), "--staged", "--history", cwd=tmp_path)
    assert result.returncode == 2
    assert "not allowed with argument" in result.stderr


def test_staged_scan_uses_index_config_and_ignore_files(tmp_path: Path):
    repository = tmp_path / "index config repo"
    _init_git_repo(repository)
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

    def git(*arguments: str) -> None:
        subprocess.run(["git", *arguments], cwd=repository, env=environment, check=True, capture_output=True)

    subprocess.run(["git", "config", "user.name", "Prompt Recon Test"], cwd=repository, env=environment, check=True)
    subprocess.run(["git", "config", "user.email", "promptrecon@example.invalid"], cwd=repository, env=environment, check=True)
    (repository / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "index_marker"\ndescription = "Index marker"\n'
        'pattern = "INDEXONLY-[A-Z]{8}"\nseverity = "high"\n',
        encoding="utf-8", newline="\n",
    )
    (repository / ".promptignore").write_text("ignored_prompt.txt\n", encoding="utf-8", newline="\n")
    (repository / ".gitignore").write_text("ignored_git.txt\n", encoding="utf-8", newline="\n")
    (repository / "target.txt").write_text("INDEXONLY-ABCDEFGH\n", encoding="utf-8", newline="\n")
    (repository / "ignored_prompt.txt").write_text("INDEXONLY-IJKLMNOP\n", encoding="utf-8", newline="\n")
    (repository / "ignored_git.txt").write_text("INDEXONLY-QRSTUVWX\n", encoding="utf-8", newline="\n")
    git("add", "-f", ".promptrecon.toml", ".promptignore", ".gitignore", "target.txt", "ignored_prompt.txt", "ignored_git.txt")
    # All of these unstaged edits would change the result if the worktree were read.
    (repository / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "worktree_marker"\ndescription = "Worktree marker"\n'
        'pattern = "WORKTREE-[A-Z]{8}"\nseverity = "high"\n',
        encoding="utf-8", newline="\n",
    )
    (repository / ".promptignore").write_text("", encoding="utf-8", newline="\n")
    (repository / ".gitignore").write_text("", encoding="utf-8", newline="\n")

    result = _run("scan", "--staged", "--format", "json", "--output", "-", cwd=repository)

    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert [(item["rule_id"], item["path"]) for item in payload["findings"]] == [("index_marker", "target.txt")]


def test_staged_scan_ignores_unstaged_only_config_and_missing_targets_return_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    repository = tmp_path / "missing staged config"
    _init_git_repo(repository)
    (repository / "only.txt").write_text("UNCONFIGURED-MARKER\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "config", "user.name", "Prompt Recon Test"], cwd=repository, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "promptrecon@example.invalid"], cwd=repository, check=True, capture_output=True)
    subprocess.run(["git", "add", "only.txt"], cwd=repository, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "initial"], cwd=repository, check=True, capture_output=True)
    (repository / "staged.txt").write_text("UNCONFIGURED-STAGED\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "staged.txt"], cwd=repository, check=True, capture_output=True)
    (repository / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "worktree_only"\ndescription = "Unstaged config"\n'
        'pattern = "UNCONFIGURED-[A-Z]{6}"\nseverity = "high"\n',
        encoding="utf-8", newline="\n",
    )
    scan = _run("scan", "--staged", "--format", "json", "--output", "-", cwd=repository)
    assert scan.returncode == 0
    assert json.loads(scan.stdout)["findings"] == []

    staged_missing = _run("scan", "--staged", "missing.txt", cwd=repository)
    history_missing = _run("scan", "--history", "missing.txt", cwd=repository)
    history_missing_head = _run("scan", "--history", "missing.txt", "--ref", "HEAD", cwd=repository)
    assert staged_missing.returncode == 2
    assert history_missing.returncode == 2
    assert history_missing_head.returncode == 2


def test_scan_history_rejects_flag_like_ref_with_exit_two(tmp_path: Path):
    repository = tmp_path / "repo"
    _init_git_repo(repository)
    result = _run("scan", "--history", "--ref", "--bad", cwd=repository)
    assert result.returncode == 2


@pytest.mark.skipif(os.name == "nt", reason="Windows symlink creation may require elevated privileges")
def test_cli_staged_and_history_ignore_worktree_symlink_at_target(tmp_path: Path):
    repository = tmp_path / "symlink-repo"
    _init_git_repo(repository)
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repository, check=True, capture_output=True, env=env)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repository, check=True, capture_output=True, env=env)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repository, check=True, capture_output=True, env=env)
    secret_value = "ghp_" + "9" * 36
    target = repository / "secret.py"
    target.write_text(f'value = "{secret_value}"\n', encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "secret.py"], cwd=repository, check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "-m", "add secret"], cwd=repository, check=True, capture_output=True, env=env)
    staged_secret = "ghp_" + "8" * 36
    target.write_text(f'value = "{staged_secret}"\n', encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "secret.py"], cwd=repository, check=True, capture_output=True, env=env)
    outside = tmp_path / "clean.py"
    outside.write_text("clean = True\n", encoding="utf-8", newline="\n")
    target.unlink()
    target.symlink_to(outside)

    staged_target = _run("scan", str(target), "--staged", "--format", "json", "--output", "-", cwd=tmp_path)
    history_target = _run("scan", str(target), "--history", "--format", "json", "--output", "-", cwd=tmp_path)
    assert staged_target.returncode == 1
    assert history_target.returncode == 1
    assert [item["path"] for item in json.loads(staged_target.stdout)["findings"]] == ["secret.py"]
    assert all(item["path"] == "secret.py" for item in json.loads(history_target.stdout)["findings"])


@pytest.mark.skipif(os.name == "nt", reason="Windows symlink creation may require elevated privileges")
@pytest.mark.parametrize("destination", ["other-repo", "same-repo", "outside", "missing"])
def test_cli_git_modes_keep_lexical_scope_through_intermediate_symlinks(
    tmp_path: Path, destination: str
):
    repository = tmp_path / "repoA"
    _init_git_repo(repository)
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "config", "user.name", "Prompt Recon Test"], cwd=repository, check=True, env=environment)
    subprocess.run(["git", "config", "user.email", "promptrecon@example.invalid"], cwd=repository, check=True, env=environment)
    source = repository / "src" / "inner" / "x.txt"
    source.parent.mkdir(parents=True)
    source.write_text("ordinary\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "-A"], cwd=repository, check=True, env=environment)
    subprocess.run(["git", "commit", "-qm", "initial"], cwd=repository, check=True, env=environment)
    source.write_text("marker LOWMARK-" + "A" * 8 + "\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "src/inner/x.txt"], cwd=repository, check=True, env=environment)
    subprocess.run(["git", "commit", "-qm", "add marker"], cwd=repository, check=True, env=environment)
    source.write_text("marker LOWMARK-" + "A" * 8 + " changed\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "src/inner/x.txt"], cwd=repository, check=True, env=environment)

    other_repo = tmp_path / "repoB"
    _init_git_repo(other_repo)
    same_repo = repository / "other"
    outside = tmp_path / "external"
    for directory in (same_repo, outside, other_repo):
        (directory / "inner").mkdir(parents=True, exist_ok=True)
    targets = {
        "other-repo": other_repo,
        "same-repo": same_repo,
        "outside": outside,
        "missing": tmp_path / "does-not-exist",
    }
    shutil.rmtree(repository / "src")
    (repository / "src").symlink_to(targets[destination], target_is_directory=True)
    target = repository / "src" / "inner" / "x.txt"
    config = _severity_config(repository)
    for mode in ("--staged", "--history"):
        result = _run(
            "scan", str(target), mode, "--config", str(config), "--format", "json", "--output", "-",
            cwd=repository,
        )
        assert result.returncode == 1, result.stderr + result.stdout
        assert [item["path"] for item in json.loads(result.stdout)["findings"]] == ["src/inner/x.txt"]


@pytest.mark.skipif(os.name == "nt", reason="Windows symlink creation may require elevated privileges")
@pytest.mark.parametrize("dangling", [False, True])
def test_cli_refuses_live_and_dangling_report_symlinks(tmp_path: Path, dangling: bool):
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    outside = tmp_path / "outside.json"
    outside.write_text("outside data\n", encoding="utf-8", newline="\n")
    output = project / "report.json"
    target = tmp_path / "missing.json" if dangling else outside
    output.symlink_to(target)
    before = outside.read_bytes()

    result = _run("scan", str(project), "--format", "json", "--output", str(output), cwd=tmp_path)

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert output.is_symlink()
    assert output.readlink() == target
    if not dangling:
        assert outside.read_bytes() == before


def test_cli_refuses_multi_hardlink_report_target_outside_project(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    outside = tmp_path / "outside.json"
    outside.write_text("outside data\n", encoding="utf-8", newline="\n")
    output = project / "report.json"
    try:
        os.link(outside, output)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"hardlinks are unavailable: {exc}")
    before = outside.read_bytes()

    result = _run("scan", str(project), "--format", "json", "--output", str(output), cwd=tmp_path)

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert outside.read_bytes() == before
    assert output.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="FIFO files are POSIX-specific")
def test_cli_refuses_fifo_report_target(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    output = project / "report.json"
    os.mkfifo(output)

    result = _run("scan", str(project), "--format", "json", "--output", str(output), cwd=tmp_path)

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert stat.S_ISFIFO(output.lstat().st_mode)


def test_rules_list_displays_custom_markup_description_literally(tmp_path: Path):
    config = tmp_path / "custom.toml"
    config.write_text(
        '[[rule]]\n'
        'id = "markup_rule"\n'
        'description = "Custom [red]warning[/red] description"\n'
        'pattern = "MARKER-[A-Z]{8}"\n'
        'severity = "high"\n',
        encoding="utf-8",
        newline="\n",
    )

    result = _run("rules", "list", "--config", str(config), cwd=tmp_path)

    assert result.returncode == 0
    compact_output = "".join(result.stdout.replace("│", "").replace("|", "").split())
    assert "Custom[red]warning[/red]description" in compact_output


@pytest.mark.parametrize(
    "arguments",
    [
        ("scan", ".", "--config"),
        ("doctor", ".", "--config"),
        ("rules", "list", "--config"),
        ("baseline", "create", ".", "--config"),
    ],
)
def test_commands_reject_builtin_rule_id_collision(tmp_path: Path, arguments: tuple[str, ...]):
    config = tmp_path / "collision.toml"
    config.write_text(
        '[[rule]]\nid = "env_secret"\ndescription = "Conflicting custom rule"\n'
        'pattern = "SYNTHETIC-[A-Z]{8}"\n',
        encoding="utf-8",
        newline="\n",
    )
    result = _run(*arguments, str(config), cwd=tmp_path)
    assert result.returncode == 2
    assert "conflicts with built-in rule" in (result.stdout + result.stderr)


def test_init_creates_directory_and_explicit_toml_targets_and_refuses_overwrite(tmp_path: Path):
    project = tmp_path / "project"
    created = _run("init", str(project))

    assert created.returncode == 0
    directory_config = project / ".promptrecon.toml"
    assert created.stdout.strip() == f"Created {directory_config}."
    assert load_config(directory_config).max_file_size == 2 * 1024 * 1024
    starter = directory_config.read_text(encoding="utf-8")
    assert "exclude = []" in starter
    assert "disable_rules = []" in starter
    assert "# [[rule]]" in starter

    explicit_config = tmp_path / "custom.toml"
    assert _run("init", str(explicit_config)).returncode == 0
    assert load_config(explicit_config).rules == ()

    blocked = _run("init", str(explicit_config))
    assert blocked.returncode == 2
    assert "use --force" in blocked.stderr

    explicit_config.write_text("invalid = [\n", encoding="utf-8")
    replaced = _run("init", str(explicit_config), "--force")
    assert replaced.returncode == 0
    assert load_config(explicit_config).max_file_size == 2 * 1024 * 1024


def test_init_example_rule_is_literal_toml_and_detects_token(tmp_path: Path):
    project = tmp_path / "project"
    assert _run("init", str(project)).returncode == 0
    generated = project / ".promptrecon.toml"
    example = Path(__file__).parents[1] / ".promptrecon.toml.example"
    assert generated.read_bytes() == example.read_bytes()
    starter = generated.read_text(encoding="utf-8")
    assert "# pattern = '\\bint_[A-Za-z0-9]{24,}\\b'" in starter
    active = "\n".join(line[2:] if line.startswith("# ") and line[2:].startswith(("[[rule]]", "id =", "description =", "pattern =", "severity =", "confidence =")) else line for line in starter.splitlines()) + "\n"
    generated.write_text(active, encoding="utf-8")
    loaded = load_config(generated)
    assert loaded.rules[0].id == "internal_token"
    token = "int_" + "123456789012345678901234"
    source = project / "sample.txt"
    source.write_text(f"credential = {token}\n", encoding="utf-8")
    result = _run("scan", str(source))
    assert result.returncode == 1
    assert "internal_token" in result.stdout


def test_doctor_reports_healthy_repository_and_tooling(tmp_path: Path):
    if shutil.which("git") is None:
        pytest.skip("Git is required for the repository health check")
    repository = tmp_path / "repo"
    _init_git_repo(repository)

    result = _run("doctor", str(repository))

    assert result.returncode == 0
    assert f"[OK] Prompt-Recon {__version__} on Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}" in result.stdout
    assert "[OK] Target:" in result.stdout
    assert "[OK] Config: using defaults" in result.stdout
    assert "[OK] Baseline: not configured" in result.stdout
    assert "[OK] Rules: built-in=" in result.stdout
    assert "[OK] Git repository:" in result.stdout
    assert "[WARN] Pre-commit hook: not installed" in result.stdout


def test_doctor_recognizes_managed_hook(tmp_path: Path):
    repository = tmp_path / "repo"
    _init_git_repo(repository)
    assert _run("hook", "install", cwd=repository).returncode == 0

    result = _run("doctor", str(repository))

    assert result.returncode == 0
    assert "[OK] Pre-commit hook: managed by Prompt-Recon" in result.stdout


def test_baseline_prune_default_targets_other_git_project(tmp_path: Path):
    one = tmp_path / "one"
    two = tmp_path / "two"
    _init_git_repo(one)
    _init_git_repo(two)
    one_baseline = one / ".promptrecon.baseline.json"
    one_baseline.write_text('{"version": 1, "entries": ["' + "a" * 64 + '"]}\n', encoding="utf-8", newline="\n")
    before = one_baseline.read_bytes()

    result = _run("baseline", "prune", "../two", cwd=one)

    assert result.returncode == 2
    assert "baseline does not exist:" in result.stderr
    assert one_baseline.read_bytes() == before
    assert not (two / ".promptrecon.baseline.json").exists()


def test_baseline_prune_refuses_explicit_cross_git_project_baseline(tmp_path: Path):
    one = tmp_path / "one"
    two = tmp_path / "two"
    _init_git_repo(one)
    _init_git_repo(two)
    one_baseline = one / ".promptrecon.baseline.json"
    one_baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8", newline="\n")
    before = one_baseline.read_bytes()

    result = _run("baseline", "prune", "../two", "--baseline", "../one/.promptrecon.baseline.json", cwd=one)

    assert result.returncode == 2
    assert "baseline prune is not allowed across different projects" in result.stderr
    assert one_baseline.read_bytes() == before


@pytest.mark.parametrize("owner_kind", ["git", "marked"])
@pytest.mark.parametrize("action", ["create", "update", "prune"])
def test_baseline_refuses_cross_project_nonexistent_nested_owner(tmp_path: Path, owner_kind: str, action: str):
    target = tmp_path / "target"
    owner = tmp_path / "owner"
    _init_git_repo(target)
    if owner_kind == "git":
        _init_git_repo(owner)
    else:
        owner.mkdir()
        (owner / ".promptrecon.toml").write_text("[scan]\n", encoding="utf-8", newline="\n")
    nested_baseline = owner / "future" / "nested" / ".promptrecon.baseline.json"
    result = _run("baseline", action, ".", "--baseline", str(nested_baseline), cwd=target)
    assert result.returncode == 2
    assert f"baseline {action} is not allowed across different projects" in result.stderr
    assert not nested_baseline.parent.exists()


def test_baseline_prune_refuses_explicit_cross_non_git_project_baseline(tmp_path: Path):
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    one_baseline = one / ".promptrecon.baseline.json"
    one_baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8", newline="\n")
    before = one_baseline.read_bytes()

    result = _run("baseline", "prune", str(two), "--baseline", str(one_baseline))

    assert result.returncode == 2
    assert "baseline prune is not allowed across different projects" in result.stderr
    assert one_baseline.read_bytes() == before


@pytest.mark.parametrize("action,extra", [("update", ()), ("create", ()), ("create", ("--force",)), ("prune", ())])
def test_baseline_mutations_refuse_sibling_git_project_baseline(
    tmp_path: Path, action: str, extra: tuple[str, ...]
):
    one = tmp_path / "one"
    two = tmp_path / "two"
    _init_git_repo(one)
    _init_git_repo(two)
    one_baseline = one / ".promptrecon.baseline.json"
    one_baseline.write_text('{"version": 1, "entries": ["' + "a" * 64 + '"]}\n', encoding="utf-8", newline="\n")
    before = one_baseline.read_bytes()

    result = _run(
        "baseline", action, str(two), "--baseline", str(one_baseline), *extra, cwd=two
    )

    assert result.returncode == 2
    assert f"baseline {action} is not allowed across different projects" in result.stderr
    assert one_baseline.read_bytes() == before


def test_baseline_update_refuses_nonexistent_sibling_git_project_baseline(tmp_path: Path):
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    _init_git_repo(repo_a)
    _init_git_repo(repo_b)
    baseline = repo_a / ".promptrecon.baseline.json"

    result = _run("baseline", "update", str(repo_b), "--baseline", str(baseline), cwd=repo_b)

    assert result.returncode == 2
    assert "baseline update is not allowed across different projects" in result.stderr
    assert not baseline.exists()


@pytest.mark.parametrize("action", ["audit", "diff"])
def test_baseline_read_only_actions_allow_sibling_git_project_baseline(tmp_path: Path, action: str):
    one = tmp_path / "one"
    two = tmp_path / "two"
    _init_git_repo(one)
    _init_git_repo(two)
    one_baseline = one / ".promptrecon.baseline.json"
    one_baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8", newline="\n")
    before = one_baseline.read_bytes()

    result = _run("baseline", action, str(two), "--baseline", str(one_baseline), cwd=two)

    assert result.returncode == 0
    assert one_baseline.read_bytes() == before


def test_baseline_create_allows_external_custom_baseline(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    custom_baseline = tmp_path / "custom-baseline.json"

    result = _run("baseline", "create", str(target), "--baseline", str(custom_baseline))

    assert result.returncode == 0
    assert json.loads(custom_baseline.read_text(encoding="utf-8"))["version"] == 2


def test_doctor_and_baseline_audit_from_subdirectory_share_project_defaults(tmp_path: Path):
    project = tmp_path / "project"
    sub = project / "sub"
    _init_git_repo(project)
    sub.mkdir()
    (project / ".promptrecon.toml").write_text("disable_rules = []\n", encoding="utf-8", newline="\n")
    (sub / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    baseline = project / ".promptrecon.baseline.json"
    baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8", newline="\n")

    doctor = _run("doctor", ".", cwd=sub)
    audited = _run("baseline", "audit", ".", cwd=sub)

    assert doctor.returncode == 0
    assert str(project / ".promptrecon.toml") in doctor.stdout
    assert str(baseline) in doctor.stdout
    assert audited.returncode == 0
    assert "active=0, out_of_scope=0, new=0" in audited.stdout


def test_rules_list_discovers_project_config_from_subdirectory(tmp_path: Path):
    project = tmp_path / "project"
    sub = project / "sub"
    _init_git_repo(project)
    sub.mkdir()
    disabled_rule = builtin_rules()[0].id
    (project / ".promptrecon.toml").write_text(
        f'[scan]\ndisable_rules = ["{disabled_rule}"]\n', encoding="utf-8", newline="\n"
    )

    listed = _run("rules", "list", "--format", "json", cwd=sub)

    assert listed.returncode == 0
    rows = json.loads(listed.stdout)
    assert next(row for row in rows if row["id"] == disabled_rule)["enabled"] is False


def test_v1_baseline_audit_and_update_resolve_from_subdirectory(tmp_path: Path):
    project = tmp_path / "project"
    sub = project / "sub"
    _init_git_repo(project)
    sub.mkdir()
    (sub / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    baseline = project / ".promptrecon.baseline.json"
    baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8", newline="\n")

    audited = _run("baseline", "audit", ".", cwd=sub)
    updated = _run("baseline", "update", ".", cwd=project)

    assert audited.returncode == 0
    assert "Baseline contains 0 fingerprint(s)" in audited.stdout
    assert updated.returncode == 0
    assert json.loads(baseline.read_text(encoding="utf-8"))["version"] == 2


def test_shared_hook_uses_active_worktree_config_and_index_with_spaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repository = tmp_path / "repository with spaces"
    repository.mkdir()
    environment = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }

    def git(cwd: Path, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *arguments],
            cwd=cwd,
            env=environment,
            capture_output=True,
            text=True,
            check=check,
        )

    git(repository, "init", "-q", "-b", "main")
    git(repository, "config", "user.name", "Prompt Recon Test")
    git(repository, "config", "user.email", "promptrecon@example.invalid")
    git(repository, "config", "commit.gpgsign", "false")
    (repository / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "main_marker"\ndescription = "Main marker"\n'
        'pattern = "MAINONLY-[A-Z]{8}"\nseverity = "high"\n',
        encoding="utf-8",
        newline="\n",
    )
    (repository / "initial.txt").write_text("clean\n", encoding="utf-8", newline="\n")
    git(repository, "add", "-A")
    git(repository, "commit", "-qm", "initial")
    linked = tmp_path / "linked worktree"
    git(repository, "worktree", "add", "-qb", "linked", str(linked))
    (linked / ".promptrecon.toml").write_text(
        '[[rule]]\nid = "linked_marker"\ndescription = "Linked marker"\n'
        'pattern = "LINKONLY-[A-Z]{8}"\nseverity = "high"\n',
        encoding="utf-8",
        newline="\n",
    )
    git(linked, "add", ".promptrecon.toml")

    monkeypatch.chdir(repository)
    with pytest.raises(SystemExit) as install_result:
        cli.main(["hook", "install"])
    assert install_result.value.code == 0
    hook = Path(git(repository, "rev-parse", "--git-path", "hooks/pre-commit").stdout.strip())
    if not hook.is_absolute():
        hook = repository / hook
    hook_content = hook.read_text(encoding="utf-8")
    assert f'cd "{repository}"' not in hook_content
    assert sys.executable in hook_content
    assert "PYTHONPATH" in hook_content

    # The staged index carries LINKONLY while the worktree file is clean.
    (linked / "blocked.txt").write_text("LINKONLY-ABCDEFGH\n", encoding="utf-8", newline="\n")
    git(linked, "add", "blocked.txt")
    (linked / "blocked.txt").write_text("clean worktree copy\n", encoding="utf-8", newline="\n")
    blocked = git(linked, "commit", "-m", "linked rule must block", check=False)
    assert blocked.returncode != 0
    assert "linked_marker" in blocked.stderr

    # The linked worktree does not inherit the main worktree's different rule.
    (linked / "blocked.txt").write_text("MAINONLY-ABCDEFGH\n", encoding="utf-8", newline="\n")
    git(linked, "add", "blocked.txt")
    accepted = git(linked, "commit", "-m", "linked config allows main marker", check=False)
    assert accepted.returncode == 0, accepted.stderr

    (repository / "main-blocked.txt").write_text("MAINONLY-ABCDEFGH\n", encoding="utf-8", newline="\n")
    git(repository, "add", "main-blocked.txt")
    main_blocked = git(repository, "commit", "-m", "main rule must block", check=False)
    assert main_blocked.returncode != 0
    assert "main_marker" in main_blocked.stderr


def test_hook_run_returns_two_and_prints_scan_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    repository = tmp_path / "repo"
    repository.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repository, check=True, capture_output=True)
    monkeypatch.chdir(repository)
    monkeypatch.setattr(cli, "_scan", lambda _args: ScanResult(errors=["staged scan failed"]))

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["hook", "run"])

    assert exit_info.value.code == 2
    assert "Prompt-Recon error: staged scan failed" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("option", "contents"),
    [("--config", "not = [\n"), ("--baseline", "not json\n")],
)
def test_doctor_returns_two_for_invalid_config_or_baseline(tmp_path: Path, option: str, contents: str):
    repository = tmp_path / "repo"
    repository.mkdir()
    invalid = tmp_path / ("invalid.toml" if option == "--config" else "invalid.json")
    invalid.write_text(contents, encoding="utf-8")

    result = _run("doctor", str(repository), option, str(invalid))

    assert result.returncode == 2
    assert "[ERROR]" in result.stdout
    expected_check = "Config" if option == "--config" else "Baseline"
    assert expected_check in result.stdout


def test_doctor_errors_on_invalid_secret_group_and_warns_unknown_disabled(tmp_path: Path):
    repository = tmp_path / "repo"
    repository.mkdir()
    config = repository / ".promptrecon.toml"
    config.write_text(
        '[scan]\ndisable_rules = ["unknown_rule"]\n\n'
        '[[rule]]\nid = "bad_group"\ndescription = "bad group"\n'
        'pattern = "TOKEN"\nsecret_group = 3\n',
        encoding="utf-8",
    )
    invalid = _run("doctor", str(repository))
    assert invalid.returncode == 2
    assert "[ERROR] Config" in invalid.stdout

    config.write_text('[scan]\ndisable_rules = ["unknown_rule"]\n', encoding="utf-8")
    warning = _run("doctor", str(repository))
    assert warning.returncode == 0
    assert "[WARN] Unknown disabled rule(s): unknown_rule" in warning.stdout


def test_rules_list_default_table_and_json_with_custom_disabled_rules(tmp_path: Path):
    default_table = _run("rules", "list")

    assert default_table.returncode == 0
    assert all(heading in default_table.stdout for heading in ("ID", "Severity", "Confidence", "Source", "Status", "Description"))
    assert "generic_secret" in default_table.stdout
    assert "builtin" in default_table.stdout

    config = tmp_path / "rules.toml"
    config.write_text(
        '[scan]\n'
        'disable_rules = ["generic_secret", "custom_marker"]\n'
        '\n'
        '[[rule]]\n'
        'id = "custom_marker"\n'
        'description = "Custom marker"\n'
        'pattern = "CUSTOMMARK-[A-Z]{8}"\n'
        'severity = "medium"\n',
        encoding="utf-8",
    )
    table = _run("rules", "list", "--config", str(config))
    payload_result = _run("rules", "list", "--config", str(config), "--format", "json")

    assert table.returncode == 0
    assert "custom_marker" in table.stdout
    assert "disabled" in table.stdout
    assert payload_result.returncode == 0
    rules = json.loads(payload_result.stdout)
    custom = next(rule for rule in rules if rule["id"] == "custom_marker")
    builtin = next(rule for rule in rules if rule["id"] == "generic_secret")
    assert custom["source"] == "custom"
    assert custom["enabled"] is False
    assert builtin["source"] == "builtin"
    assert builtin["enabled"] is False


def test_scan_min_severity_filters_reported_findings_and_fail_on_sets_exit_threshold(tmp_path: Path):
    _severity_config(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_text("LOWMARK-ABCDEFGH\nHIGHMARK-ABCDEFGH\n", encoding="utf-8")

    filtered = _run("scan", str(source), "--min-severity", "high")
    threshold = _run("scan", str(source), "--fail-on", "critical")

    assert filtered.returncode == 1
    assert "high_marker" in filtered.stdout
    assert "low_marker" not in filtered.stdout
    assert threshold.returncode == 0
    assert "low_marker" in threshold.stdout
    assert "high_marker" in threshold.stdout


def test_scan_verbose_diagnostics_and_quiet_output(tmp_path: Path):
    config = _severity_config(tmp_path)
    source = tmp_path / "sample.txt"
    source.write_text("HIGHMARK-ABCDEFGH\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    write_baseline_entries(baseline, ["a" * 64])

    verbose = _run("scan", str(source), "--baseline", str(baseline), "--verbose")

    assert verbose.returncode == 1
    assert f"Target: {source}" in verbose.stderr
    assert "Mode: worktree" in verbose.stderr
    assert f"Config: {config} (found)" in verbose.stderr
    assert f"Active rules: {len(builtin_rules()) + 2}" in verbose.stderr
    assert f"Baseline: {baseline} (1 entries)" in verbose.stderr
    assert "scanned=1" in verbose.stderr
    assert "findings=1" in verbose.stderr
    assert "errors=0" in verbose.stderr

    quiet = _run("scan", str(source), "--quiet")

    assert quiet.returncode == 1
    assert len(quiet.stdout.splitlines()) == 1
    assert quiet.stdout.startswith("[high] sample.txt:1 high_marker ")
    assert "Prompt-Recon findings" not in quiet.stdout
    assert "Scanned " not in quiet.stdout

    clean = tmp_path / "clean.txt"
    clean.write_text("ordinary content\n", encoding="utf-8")
    quiet_clean = _run("scan", str(clean), "--quiet")

    assert quiet_clean.returncode == 0
    assert quiet_clean.stdout == ""


def test_scan_verbose_and_quiet_are_mutually_exclusive():
    result = _run("scan", "--verbose", "--quiet")

    assert result.returncode == 2
    assert "not allowed with argument" in result.stderr


@pytest.mark.parametrize(
    "reserved_name",
    [".promptrecon.toml", ".promptrecon.baseline.json", ".promptignore", ".gitignore"],
)
def test_scan_protects_nonexistent_reserved_project_paths(tmp_path: Path, reserved_name: str):
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    destination = project / reserved_name
    assert not destination.exists()

    result = _run("scan", str(project), "--format", "json", "--output", str(destination), cwd=tmp_path)

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert not destination.exists()


@pytest.mark.parametrize("max_file_size", [1024**3 + 1, 2**63 - 1])
@pytest.mark.parametrize("command", ["doctor", "scan"])
def test_commands_reject_oversized_config_max_file_size_with_exit_two(
    tmp_path: Path, max_file_size: int, command: str
):
    config = tmp_path / ".promptrecon.toml"
    config.write_text(
        f"[scan]\nmax_file_size = {max_file_size}\n",
        encoding="utf-8",
        newline="\n",
    )
    if command == "doctor":
        result = _run("doctor", str(tmp_path), cwd=tmp_path)
        assert "[ERROR] Config" in result.stdout
    else:
        result = _run("scan", str(tmp_path), cwd=tmp_path)

    assert result.returncode == 2
    assert "scan.max_file_size must not exceed" in result.stdout + result.stderr
    assert "OverflowError" not in result.stdout + result.stderr


def test_staged_verbose_reports_config_source_from_git_index(tmp_path: Path):
    repository = tmp_path / "staged config source"
    _init_git_repo(repository)
    environment = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        ["git", "config", "user.name", "Prompt Recon Test"],
        cwd=repository,
        env=environment,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "promptrecon@example.invalid"],
        cwd=repository,
        env=environment,
        check=True,
        capture_output=True,
    )
    (repository / ".promptrecon.toml").write_text(
        '[scan]\nmax_file_size = 4096\n', encoding="utf-8", newline="\n"
    )
    (repository / "clean.txt").write_text("ordinary content\n", encoding="utf-8", newline="\n")
    subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "add", ".promptrecon.toml", "clean.txt"],
        cwd=repository,
        env=environment,
        check=True,
        capture_output=True,
    )
    (repository / ".promptrecon.toml").unlink()

    indexed = _run("scan", "--staged", "--verbose", cwd=repository)
    assert indexed.returncode == 0, indexed.stderr
    assert "Config source: Git index" in indexed.stderr
    assert "Config: index:.promptrecon.toml (found)" in indexed.stderr

    subprocess.run(
        ["git", "rm", "--cached", ".promptrecon.toml"],
        cwd=repository,
        env=environment,
        check=True,
        capture_output=True,
    )
    defaults = _run("scan", "--staged", "--verbose", cwd=repository)
    assert defaults.returncode == 0, defaults.stderr
    assert "Config source: Built-in defaults" in defaults.stderr
    assert "Config: index:.promptrecon.toml (not found; using defaults)" in defaults.stderr


def test_quiet_report_keeps_errors_on_stderr(capsys: pytest.CaptureFixture[str]):
    path = f"nested/{'x' * 120}.txt"
    finding = Finding("sample_rule", path, 1, Severity.HIGH, 1.0, "[REDACTED]", "a" * 64)

    render_report(ScanResult(findings=[finding], errors=["cannot read other.txt"]), "console", None, quiet=True)

    captured = capsys.readouterr()
    assert captured.out == f"[high] {path}:1 sample_rule [REDACTED]\n"
    assert "Prompt-Recon error: cannot read other.txt" in captured.err


def test_init_rejects_unsafe_targets_and_preserves_regular_file_mode(tmp_path: Path):
    dir_project = tmp_path / "dir_target"
    dir_project.mkdir()
    (dir_project / ".promptrecon.toml").mkdir()
    dir_res = _run("init", str(dir_project), "--force", cwd=tmp_path)
    assert dir_res.returncode == 2
    assert "refusing to write unsafe config target" in dir_res.stderr
    assert (dir_project / ".promptrecon.toml").is_dir()

    hl_project = tmp_path / "hardlink_target"
    hl_project.mkdir()
    original = hl_project / "original.toml"
    original.write_text("[scan]\nmax_file_size = 1024\n", encoding="utf-8", newline="\n")
    target = hl_project / ".promptrecon.toml"
    try:
        os.link(original, target)
    except (OSError, NotImplementedError):
        pass
    else:
        hl_res = _run("init", str(hl_project), "--force", cwd=tmp_path)
        assert hl_res.returncode == 2
        assert "refusing to write unsafe config target" in hl_res.stderr
        assert target.lstat().st_nlink == 2

    sym_project = tmp_path / "symlink_target"
    sym_project.mkdir()
    dangling = sym_project / ".promptrecon.toml"
    try:
        dangling.symlink_to(sym_project / "missing.toml")
    except (OSError, NotImplementedError):
        pass
    else:
        dangling_res = _run("init", str(sym_project), cwd=tmp_path)
        assert dangling_res.returncode == 2
        assert "refusing to write unsafe config target" in dangling_res.stderr
        assert dangling.is_symlink()

        live_project = tmp_path / "live_symlink"
        live_project.mkdir()
        victim = tmp_path / "victim.toml"
        victim.write_text("[scan]\nexclude = ['keep']\n", encoding="utf-8", newline="\n")
        live = live_project / ".promptrecon.toml"
        live.symlink_to(victim)
        live_res = _run("init", str(live_project), "--force", cwd=tmp_path)
        assert live_res.returncode == 2
        assert "refusing to write unsafe config target" in live_res.stderr
        assert live.is_symlink()
        assert victim.read_text(encoding="utf-8") == "[scan]\nexclude = ['keep']\n"

    mode_project = tmp_path / "mode_target"
    mode_project.mkdir()
    cfg = mode_project / ".promptrecon.toml"
    cfg.write_text("[scan]\nexclude = []\n", encoding="utf-8", newline="\n")
    if os.name != "nt":
        os.chmod(cfg, 0o600)
    force_res = _run("init", str(mode_project), "--force", cwd=tmp_path)
    assert force_res.returncode == 0, force_res.stderr
    if os.name != "nt":
        assert (cfg.stat().st_mode & 0o777) == 0o600


def test_scan_rejects_multiple_legacy_output_flags(tmp_path: Path):
    project = tmp_path / "legacy_flags"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    jsonl_out = tmp_path / "report.jsonl"
    csv_out = tmp_path / "report.csv"

    result = _run("scan", str(project), "--jsonl", str(jsonl_out), "--csv", str(csv_out), cwd=tmp_path)

    assert result.returncode == 2
    assert "multiple legacy output flags cannot be combined" in result.stderr
    assert not jsonl_out.exists()
    assert not csv_out.exists()


def test_doctor_reports_fifo_target_and_unreadable_subdirectory_errors(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("FIFO and POSIX chmod 000 checks are POSIX-only")

    fifo_dir = tmp_path / "fifo_case"
    fifo_dir.mkdir()
    fifo = fifo_dir / "pipe"
    os.mkfifo(fifo)
    fifo_res = _run("doctor", str(fifo), cwd=tmp_path)
    assert fifo_res.returncode == 2
    assert "[ERROR] Target:" in fifo_res.stdout
    assert "not a regular file or directory" in fifo_res.stdout

    locked_project = tmp_path / "locked_case"
    locked_sub = locked_project / "locked"
    locked_sub.mkdir(parents=True)
    (locked_sub / ".promptignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    os.chmod(locked_sub, 0o000)
    try:
        doctor_res = _run("doctor", str(locked_project), cwd=tmp_path)
    finally:
        os.chmod(locked_sub, 0o755)
    assert doctor_res.returncode == 2
    assert "[ERROR] Ignore configuration:" in doctor_res.stdout
