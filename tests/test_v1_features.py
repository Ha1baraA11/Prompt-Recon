import argparse
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

import pytest
from rich.console import Console

import promptrecon.baseline as baseline_module
import promptrecon.cli as cli_module
from promptrecon.baseline import (
    Baseline,
    BaselineScope,
    compare_baseline,
    load_baseline,
    write_baseline,
    write_baseline_entries,
)
from promptrecon.config import load_config
from promptrecon.context import baseline_owner_root, resolve_scan_context
from promptrecon.core import (
    build_ignore_spec,
    fingerprint,
    is_scannable_bytes,
    load_ignore_patterns,
    match_content,
    normalize_ignore_text,
    scan_content,
    scan_file,
    scan_worktree,
    should_ignore,
)
from promptrecon.models import Finding, Rule, ScanOptions, ScanResult, Severity
from promptrecon.reporters import format_json, format_jsonl, format_sarif, render_console, render_report
from promptrecon.rules.defaults import builtin_rules


def test_detection_is_redacted_and_allowlisted():
    content = 'token = "real-value-12345678"\n# promptrecon: allow\nsecret = "known-value-12345678"\n'  # promptrecon: allow
    findings = scan_content(content, builtin_rules(), "settings.py")
    assert findings
    assert all("real-value" not in item.redacted for item in findings)
    assert all("known-value" not in item.redacted for item in findings)


def test_baseline_contains_fingerprints_only(tmp_path: Path):
    finding = Finding("demo", "a.py", 1, Severity.HIGH, 1.0, "[REDACTED]", fingerprint("demo", "a.py", "secret-value"))  # promptrecon: allow
    path = tmp_path / "baseline.json"
    write_baseline(path, [finding])
    payload = json.loads(path.read_text())
    assert payload["entries"] == [finding.fingerprint]
    assert "secret-value" not in path.read_text()  # promptrecon: allow
    assert load_baseline(path).contains(finding)


def test_special_finding_path_is_literal_in_console_and_encoded_only_in_sarif():
    path = "dir/[red]file #1 %25 中文.py"
    finding = Finding("demo_rule", path, 3, Severity.HIGH, 1.0, "[REDACTED]", "a" * 64)
    result = ScanResult(findings=[finding])
    console_output = io.StringIO()

    render_console(result, console=Console(file=console_output, color_system=None, width=180))

    assert path in console_output.getvalue()
    sarif_path = json.loads(format_sarif(result))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert sarif_path == quote(path, safe="/-._~")
    json_path = json.loads(format_json(result))["findings"][0]["path"]
    jsonl_path = json.loads(format_jsonl(result).splitlines()[0])["path"]
    assert json_path == path
    assert jsonl_path == path


def test_render_report_refuses_symlinks_hardlinks_and_special_files(tmp_path: Path):
    result = ScanResult()
    outside = tmp_path / "outside.json"
    outside.write_text("keep\n", encoding="utf-8", newline="\n")
    linked = tmp_path / "hardlink.json"
    try:
        os.link(outside, linked)
    except (NotImplementedError, OSError):
        linked = None
    if linked is not None:
        with pytest.raises(ValueError, match="refusing to overwrite"):
            render_report(result, "json", str(linked))
        assert outside.read_text(encoding="utf-8") == "keep\n"
    if os.name != "nt":
        dangling = tmp_path / "dangling.json"
        dangling.symlink_to(tmp_path / "missing.json")
        with pytest.raises(ValueError, match="refusing to overwrite"):
            render_report(result, "json", str(dangling))
        assert dangling.is_symlink()
        fifo = tmp_path / "pipe.json"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="refusing to overwrite"):
            render_report(result, "json", str(fifo))
        assert stat.S_ISFIFO(fifo.lstat().st_mode)


def test_v1_baseline_loads_and_writes_as_v2_with_relative_scope(tmp_path: Path):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 1, "entries": ["a" * 64]}), encoding="utf-8")
    legacy = load_baseline(path)
    assert legacy.version == 1
    assert legacy.scope is None
    write_baseline_entries(path, legacy.entries, force=True, scope=BaselineScope("worktree", "sub"))
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["version"] == 2
    assert payload["scope"] == {"type": "worktree", "target": "sub"}
    assert str(tmp_path) not in path.read_text(encoding="utf-8")
    assert load_baseline(path).scope == BaselineScope("worktree", "sub")


@pytest.mark.parametrize("bad_fingerprint", ["g" * 64, "A" * 64])
def test_baseline_rejects_non_lowercase_sha256_fingerprints(tmp_path: Path, bad_fingerprint: str):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 2, "entries": [bad_fingerprint]}), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="fingerprints"):
        load_baseline(path)


@pytest.mark.parametrize("version", [True, False])
def test_baseline_rejects_boolean_versions(tmp_path: Path, version: bool):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": version, "entries": []}), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="unsupported"):
        load_baseline(path)


@pytest.mark.parametrize("unverified", ["bad", ["g" * 64], ["A" * 64], ["b" * 64]])
def test_baseline_rejects_invalid_or_non_subset_unverified_entries(tmp_path: Path, unverified):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 2, "entries": ["a" * 64], "unverified_entries": unverified}), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="unverified"):
        load_baseline(path)


def test_baseline_writes_sorted_unverified_entries_and_omits_empty(tmp_path: Path):
    path = tmp_path / "baseline.json"
    entries = {"a" * 64, "b" * 64}
    write_baseline_entries(path, entries, unverified_entries=["b" * 64])
    assert json.loads(path.read_text(encoding="utf-8"))["unverified_entries"] == ["b" * 64]
    write_baseline_entries(path, entries, force=True)
    assert "unverified_entries" not in json.loads(path.read_text(encoding="utf-8"))


def test_baseline_writer_rejects_invalid_or_non_subset_fingerprints(tmp_path: Path):
    path = tmp_path / "baseline.json"
    with pytest.raises(ValueError, match="fingerprints"):
        write_baseline_entries(path, ["g" * 64])
    with pytest.raises(ValueError, match="unverified"):
        write_baseline_entries(path, ["a" * 64], unverified_entries=["b" * 64])


def test_audit_diff_and_update_distinguish_verified_stale_from_unverified(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "active.py")
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0
    active = json.loads(baseline_path.read_text(encoding="utf-8"))["entries"][0]
    unverified = "a" * 64
    verified_stale = "b" * 64
    config_fingerprint = json.loads(baseline_path.read_text(encoding="utf-8"))["config_fingerprint"]
    write_baseline_entries(
        baseline_path, [active, unverified, verified_stale], force=True,
        scope=BaselineScope("worktree"), config_fingerprint=config_fingerprint,
        unverified_entries=[unverified],
    )

    for action in ("audit", "diff"):
        result = _baseline_command(action, project, baseline_path)
        assert "stale=1, unverified=1" in result.stdout
        if action == "diff":
            assert "- " + verified_stale[:12] in result.stdout
            assert "? " + unverified[:12] in result.stdout
    updated = _baseline_command("update", project, baseline_path)
    assert "removed/stale=1, unverified=1" in updated.stdout
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert verified_stale not in payload["entries"]
    assert payload["unverified_entries"] == [unverified]


def test_config_switch_updates_preserve_unverified_entries_until_verified(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    old_path = project / "old.py"
    new_path = project / "new.py"
    _write_test_secret(old_path)
    config_path = project / ".promptrecon.toml"
    config_path.write_text('[scan]\nexclude = ["new.py"]\n', encoding="utf-8", newline="\n")
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0
    original = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])

    _write_test_secret(new_path, "new-secret-value-5678")
    config_path.write_text('[scan]\nexclude = ["old.py"]\n', encoding="utf-8", newline="\n")
    assert _baseline_command("update", project, baseline_path).returncode == 0
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    protected = set(payload["unverified_entries"])
    assert original <= protected
    for _ in range(3):
        assert _baseline_command("update", project, baseline_path).returncode == 0
    final_payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected <= set(final_payload["entries"])
    assert protected <= set(final_payload["unverified_entries"])

    config_path.write_text('[scan]\nexclude = ["new.py"]\n', encoding="utf-8", newline="\n")
    for action in ("update", "audit", "diff", "update"):
        result = _baseline_command(action, project, baseline_path)
        assert result.returncode in (0, 1)
        if action in ("audit", "diff"):
            assert "unverified=" in result.stdout
    final_payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected <= set(final_payload["entries"])
    assert len(final_payload["unverified_entries"]) == 1
    assert _baseline_command("prune", project, baseline_path).returncode == 2


def test_config_a_b_c_to_a_cycle_preserves_all_entries_and_diff_details(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "a.py", "alpha-secret-value-1111")
    _write_test_secret(project / "b.py", "bravo-secret-value-2222")
    _write_test_secret(project / "c.py", "charlie-secret-value-3333")
    config_path = project / ".promptrecon.toml"
    baseline_path = project / ".promptrecon.baseline.json"

    config_path.write_text('[scan]\nexclude = ["b.py", "c.py"]\n', encoding="utf-8", newline="\n")
    assert _baseline_command("create", project, baseline_path).returncode == 0
    fp_a = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])

    config_path.write_text('[scan]\nexclude = ["a.py", "c.py"]\n', encoding="utf-8", newline="\n")
    assert _baseline_command("update", project, baseline_path).returncode == 0
    after_b = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert len(after_b["entries"]) == 2
    assert set(after_b["unverified_entries"]) == fp_a

    config_path.write_text('[scan]\nexclude = ["a.py", "b.py"]\n', encoding="utf-8", newline="\n")
    assert _baseline_command("update", project, baseline_path).returncode == 0
    after_c = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert len(after_c["entries"]) == 3
    assert set(after_c["unverified_entries"]) == set(after_b["entries"])

    config_path.write_text('[scan]\nexclude = ["b.py", "c.py"]\n', encoding="utf-8", newline="\n")
    diff_out = _baseline_command("diff", project, baseline_path)
    assert diff_out.returncode == 0
    assert "active=1, added=0, unverified=2" in diff_out.stdout
    assert "  = " in diff_out.stdout
    assert "? " in diff_out.stdout
    for _ in range(2):
        assert _baseline_command("update", project, baseline_path).returncode == 0
    final_payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert set(final_payload["entries"]) == set(after_c["entries"])
    assert set(final_payload["unverified_entries"]) == set(after_c["entries"]) - fp_a
    assert _baseline_command("prune", project, baseline_path).returncode == 2


def test_partial_update_preserves_whole_repo_unverified_entries(tmp_path: Path, capsys):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    _write_test_secret(nested / "partial.py", "partial-secret-value-9876")
    baseline_path = project / ".promptrecon.baseline.json"
    protected = "a" * 64
    write_baseline_entries(
        baseline_path, [protected], scope=BaselineScope("worktree"),
        config_fingerprint="b" * 64, unverified_entries=[protected],
    )

    args = cli_module.build_parser().parse_args(["baseline", "update", str(nested), "--baseline", str(baseline_path)])
    assert cli_module.cmd_baseline(args) == 0
    assert "out_of_scope_preserved=1" in capsys.readouterr().out
    assert cli_module.cmd_baseline(args) == 0
    capsys.readouterr()
    audit_args = cli_module.build_parser().parse_args(["baseline", "audit", str(nested), "--baseline", str(baseline_path)])
    assert cli_module.cmd_baseline(audit_args) == 0
    assert "out_of_scope=" in capsys.readouterr().out
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected in payload["entries"]
    assert protected in payload["unverified_entries"]
    assert set(payload["unverified_entries"]) <= set(payload["entries"])


def test_direct_legacy_update_migrates_before_prune(tmp_path: Path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "active.py")
    baseline_path = project / ".promptrecon.baseline.json"
    baseline_path.write_text(json.dumps({"version": 1, "entries": ["a" * 64]}), encoding="utf-8", newline="\n")
    prune_args = cli_module.build_parser().parse_args(["baseline", "prune", str(project), "--baseline", str(baseline_path)])
    with pytest.raises(ValueError, match="run baseline update first"):
        cli_module.cmd_baseline(prune_args)
    update_args = cli_module.build_parser().parse_args(["baseline", "update", str(project), "--baseline", str(baseline_path)])
    assert cli_module.cmd_baseline(update_args) == 0
    assert "unverified=1" in capsys.readouterr().out
    migrated = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert migrated["version"] == 2
    assert "unverified_entries" not in migrated
    assert cli_module.cmd_baseline(prune_args) == 0


def test_direct_baseline_updates_cover_clean_and_conservative_state_transitions(tmp_path: Path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "active.py")
    baseline_path = project / ".promptrecon.baseline.json"

    create_args = cli_module.build_parser().parse_args(["baseline", "create", str(project), "--baseline", str(baseline_path)])
    assert cli_module.cmd_baseline(create_args) == 0
    create_output = capsys.readouterr().out
    assert "Wrote 1 fingerprint(s)" in create_output

    config_path = project / ".promptrecon.toml"
    config_path.write_text("[scan]\nmax_file_size = 1024\n", encoding="utf-8", newline="\n")
    update_args = cli_module.build_parser().parse_args(["baseline", "update", str(project), "--baseline", str(baseline_path)])
    assert cli_module.cmd_baseline(update_args) == 0
    conservative_output = capsys.readouterr().out
    assert "unverified=0" in conservative_output

    assert cli_module.cmd_baseline(update_args) == 0
    clean_output = capsys.readouterr().out
    assert "active/retained=1, added=0, removed/stale=0" in clean_output


def test_worktree_ignore_snapshot_is_shared_with_config_fingerprint(tmp_path: Path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    ignore = project / ".promptignore"
    ignore.write_text("first-pattern\n", encoding="utf-8", newline="\n")
    (project / ".gitignore").write_text("git-pattern\n", encoding="utf-8", newline="\n")
    args = argparse.Namespace(
        directory=str(project), path=None, config=None, baseline=None, staged=False,
        history=False, ref="--all", rules_dir=None,
    )
    original_build = cli_module.build_ignore_spec
    seen = {}

    def capture_build(root, excludes, *, ignore_file_texts=None):
        seen["texts"] = ignore_file_texts
        ignore.write_text("second-pattern\n", encoding="utf-8", newline="\n")
        return original_build(root, excludes, ignore_file_texts=ignore_file_texts)

    monkeypatch.setattr(cli_module, "build_ignore_spec", capture_build)
    cli_module._scan_with_rules(args)
    assert args._scan_ignore_texts == seen["texts"] == {
        ".gitignore": "git-pattern\n", ".promptignore": "first-pattern\n",
    }
    assert cli_module._config_fingerprint(args._scan_config, project, args._scan_ignore_texts) == cli_module._config_fingerprint(
        args._scan_config, project, seen["texts"]
    )


@pytest.mark.parametrize(("read_data", "expected_unverified"), [(b"x", 1), (b"\0", 0)])
def test_worktree_file_growing_after_stat_counts_only_text_as_unverified(tmp_path: Path, monkeypatch, read_data: bytes, expected_unverified: int):
    project = tmp_path / "project"
    project.mkdir()
    growing = project / "growing.txt"
    growing.write_text("small", encoding="utf-8")
    original_open = Path.open

    class GrowingReader:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, size=-1):
            return read_data * (size + 1)

    def growing_open(path, *args, **kwargs):
        if path == growing:
            return GrowingReader()
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", growing_open)
    result = scan_worktree(
        ScanOptions(root=project, max_file_size=8, project_root=project),
        builtin_rules(), build_ignore_spec(project, []),
    )
    assert result.unverified_files == expected_unverified


@pytest.mark.parametrize("legacy_version", [1, 2])
def test_legacy_baseline_requires_update_before_prune(tmp_path: Path, legacy_version: int):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "sample.py")
    path = project / ".promptrecon.baseline.json"
    payload = {"version": legacy_version, "entries": ["a" * 64]}
    if legacy_version == 2:
        payload["scope"] = {"type": "worktree", "target": "."}
    path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
    assert _baseline_command("prune", project, path).returncode == 2
    updated = _baseline_command("update", project, path)
    assert updated.returncode == 0
    assert "unverified=" in updated.stdout
    upgraded = json.loads(path.read_text(encoding="utf-8"))
    assert upgraded["version"] == 2
    assert len(upgraded["config_fingerprint"]) == 64
    assert "a" * 64 in upgraded["entries"]
    assert _baseline_command("prune", project, path).returncode == 0


@pytest.mark.parametrize("change", ["max_size", "oversize", "exclude", "disable", "custom_rule"])
def test_config_or_unverified_changes_block_prune_but_update_preserves(tmp_path: Path, change: str):
    project = tmp_path / "project"
    project.mkdir()
    _write_test_secret(project / "sample.py")
    path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, path).returncode == 0
    original = json.loads(path.read_text(encoding="utf-8"))["entries"]
    config = project / ".promptrecon.toml"
    if change == "max_size":
        config.write_text("[scan]\nmax_file_size = 20\n", encoding="utf-8", newline="\n")
    elif change == "oversize":
        (project / "large.txt").write_text("x" * (2 * 1024 * 1024 + 1), encoding="utf-8", newline="\n")
    elif change == "exclude":
        config.write_text(' [scan]\nexclude = ["sample.py"]\n', encoding="utf-8", newline="\n")
    elif change == "disable":
        config.write_text(' [scan]\ndisable_rules = ["generic_secret"]\n', encoding="utf-8", newline="\n")
    else:
        config.write_text('[[rule]]\nid = "custom"\ndescription = "custom"\npattern = "MARK-[A-Z]{4}"\n', encoding="utf-8", newline="\n")
    before = path.read_bytes()
    refused = _baseline_command("prune", project, path)
    assert refused.returncode == 2
    assert path.read_bytes() == before
    audited = _baseline_command("audit", project, path)
    assert "unverified=" in audited.stdout
    updated = _baseline_command("update", project, path)
    assert updated.returncode == 0
    assert "unverified=" in updated.stdout
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(original) <= set(payload["entries"])
    assert len(payload["config_fingerprint"]) == 64


def test_large_binary_assets_do_not_mark_baseline_unverified(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "asset.bin").write_bytes(b"\0" + b"x" * (2 * 1024 * 1024))
    (project / ".venv").mkdir()
    (project / ".venv" / "ignored.txt").write_text("x" * (2 * 1024 * 1024 + 1), encoding="utf-8")
    path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, path).returncode == 0
    assert _baseline_command("prune", project, path).returncode == 0


def test_config_fingerprint_redacts_inputs_and_normalizes_ignore_newlines(tmp_path: Path):
    from promptrecon.cli import _config_fingerprint

    project = tmp_path / "project"
    project.mkdir()
    config = project / ".promptrecon.toml"
    config.write_text('exclude = ["private/path"]\n', encoding="utf-8")
    lf = _config_fingerprint(load_config(config), project, {".promptignore": "private-pattern\n"})
    crlf = _config_fingerprint(load_config(config), project, {".promptignore": "private-pattern\r\n"})
    assert lf == crlf
    path = project / ".promptrecon.baseline.json"
    write_baseline_entries(path, [], scope=BaselineScope("worktree"), config_fingerprint=lf)
    serialized = path.read_text(encoding="utf-8")
    assert "private/path" not in serialized
    assert "private-pattern" not in serialized
    assert str(project) not in serialized
    assert json.loads(serialized)["config_fingerprint"] == lf


def test_baseline_owner_fallback_for_external_paths(tmp_path: Path):
    nested = tmp_path / "not-created" / ".promptrecon.baseline.json"
    assert baseline_owner_root(nested) == nested.parent
    assert baseline_owner_root(tmp_path / "custom-baseline.json") is None


@pytest.mark.parametrize("bad_fingerprint", ["A" * 64, "not-a-digest"])
def test_baseline_rejects_invalid_top_level_config_fingerprint(tmp_path: Path, bad_fingerprint: str):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 2, "entries": [], "config_fingerprint": bad_fingerprint}), encoding="utf-8")
    with pytest.raises(ValueError, match="config fingerprint"):
        load_baseline(path)


def test_baseline_write_validates_fingerprint_and_v1_ignores_optional_field(tmp_path: Path):
    path = tmp_path / "baseline.json"
    with pytest.raises(ValueError, match="config fingerprint"):
        write_baseline_entries(path, [], config_fingerprint="invalid")
    path.write_text(json.dumps({"version": 1, "entries": [], "config_fingerprint": "invalid"}), encoding="utf-8")
    assert load_baseline(path).config_fingerprint is None


def test_scan_context_discovers_git_and_marker_roots(tmp_path: Path):
    repo = tmp_path / "repo"
    sub = repo / "sub"
    sub.mkdir(parents=True)
    _init_baseline_test_repo(repo)
    source = sub / "file.py"
    source.write_text("x = 1\n", encoding="utf-8")
    context = resolve_scan_context(source)
    assert context.project_root == repo.resolve()
    assert context.relative_target == "sub/file.py"
    assert context.scope_label == "single-file"
    assert context.config_path == repo / ".promptrecon.toml"

    marked = tmp_path / "marked"
    nested = marked / "nested"
    nested.mkdir(parents=True)
    (marked / ".promptrecon.baseline.json").write_text('{"version": 1, "entries": []}\n', encoding="utf-8")
    nested_file = nested / "sample.py"
    nested_file.write_text("x = 1\n", encoding="utf-8")
    marked_context = resolve_scan_context(nested_file)
    assert marked_context.project_root == marked.resolve()
    assert marked_context.relative_target == "nested/sample.py"
    assert marked_context.baseline_path == marked / ".promptrecon.baseline.json"


def test_full_subdirectory_and_single_file_scans_share_paths_and_fingerprints(tmp_path: Path):
    project = tmp_path / "project"
    sub = project / "sub"
    sub.mkdir(parents=True)
    source = sub / "secret.py"
    secret = "identical-secret-value-1234"  # promptrecon: allow
    _write_test_secret(source, secret)
    rules = builtin_rules()
    ignore = build_ignore_spec(project, ())
    scans = (
        scan_worktree(ScanOptions(project, project_root=project), rules, ignore),
        scan_worktree(ScanOptions(sub, project_root=project), rules, ignore),
        scan_worktree(ScanOptions(source, project_root=project), rules, ignore),
    )
    findings = [next(item for item in result.findings if item.path == "sub/secret.py") for result in scans]
    assert {item.path for item in findings} == {"sub/secret.py"}
    assert len({item.fingerprint for item in findings}) == 1


def test_baseline_rejects_bad_files_and_requires_force(tmp_path: Path):
    path = tmp_path / "baseline.json"
    path.write_text("not json")
    with pytest.raises(ValueError):
        load_baseline(path)
    path.write_text(json.dumps({"version": 3, "entries": []}))
    with pytest.raises(ValueError):
        load_baseline(path)
    finding = Finding("demo", "a.py", 1, Severity.HIGH, 1.0, "[REDACTED]", "a" * 64)
    with pytest.raises(FileExistsError):
        write_baseline(path, [finding])
    write_baseline(path, [finding], force=True)


@pytest.mark.parametrize(
    "scope_type,target,ref",
    [
        ("invalid", ".", None),
        ("worktree", "", None),
        ("worktree", "/absolute", None),
        ("worktree", "C:/absolute", None),
        ("worktree", "nested\\target", None),
        ("worktree", "nested/../target", None),
        ("worktree", ".", 1),
    ],
)
def test_baseline_scope_rejects_invalid_values(scope_type: str, target: str, ref: object):
    with pytest.raises(ValueError):
        BaselineScope(scope_type, target, ref)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {"type": "worktree", "target": ".", "extra": "value"},
        {"type": "unknown", "target": "."},
        {"type": "worktree", "target": 1},
        {"type": "worktree", "target": ".", "ref": 1},
        {"type": "worktree", "target": "../outside"},
    ],
)
def test_baseline_scope_from_dict_rejects_invalid_shapes(value: object):
    with pytest.raises(ValueError):
        BaselineScope.from_dict(value)


@pytest.mark.parametrize(
    "payload",
    [
        {"version": 2, "entries": [], "scope": []},
        {"version": 2, "entries": [], "scope": {"type": "worktree", "target": "../outside"}},
        {"version": 2, "entries": [], "scope": {"type": "worktree", "target": ".", "extra": True}},
        {"version": 2, "entries": ["short"]},
        {"version": 2, "entries": [1]},
    ],
)
def test_load_baseline_rejects_invalid_scope_and_fingerprints(tmp_path: Path, payload: dict[str, object]):
    path = tmp_path / "invalid-baseline.json"
    path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError):
        load_baseline(path)


def test_compare_baseline_splits_active_stale_and_added():
    first = Finding("demo", "a.py", 1, Severity.HIGH, 1.0, "[REDACTED]", "a" * 64)
    second = Finding("demo", "b.py", 1, Severity.HIGH, 1.0, "[REDACTED]", "b" * 64)
    third = Finding("demo", "c.py", 1, Severity.HIGH, 1.0, "[REDACTED]", "c" * 64)

    diff = compare_baseline(Baseline(frozenset({first.fingerprint, second.fingerprint})), [first, third])

    assert diff.active == frozenset({first.fingerprint})
    assert diff.stale == frozenset({second.fingerprint})
    assert diff.added == frozenset({third.fingerprint})


def _baseline_command(
    action: str,
    target: Path,
    baseline: Path,
    *options: str,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", action, str(target), *options, "--baseline", str(baseline)],
        capture_output=True,
        text=True,
        cwd=cwd,
    )


def _init_baseline_test_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)


def _write_test_secret(path: Path, value: str = "sample-secret-value-1234") -> None:
    path.write_text(f'api_key = "{value}"\n', encoding="utf-8")


def test_ignored_single_file_update_stays_unverified_until_full_scan(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    ignored = project / "ignored.py"
    _write_test_secret(ignored)
    (project / ".gitignore").write_text("ignored.py\n", encoding="utf-8", newline="\n")
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0
    assert json.loads(baseline_path.read_text(encoding="utf-8"))["entries"] == []

    partial = _baseline_command("update", ignored, baseline_path)
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert partial.returncode == 0
    assert len(payload["entries"]) == 1
    assert payload["unverified_entries"] == payload["entries"]
    for action in ("audit", "diff"):
        result = _baseline_command(action, project, baseline_path)
        assert "unverified=1" in result.stdout
        assert "stale=1" not in result.stdout
    assert _baseline_command("prune", project, baseline_path).returncode == 2
    assert _baseline_command("update", project, baseline_path).returncode == 0
    assert json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"] == payload["entries"]

    (project / ".gitignore").unlink()
    promoted = _baseline_command("update", project, baseline_path)
    assert promoted.returncode == 0
    assert "unverified=0" in promoted.stdout
    assert "unverified_entries" not in json.loads(baseline_path.read_text(encoding="utf-8"))
    ignored.unlink()
    stale = _baseline_command("audit", project, baseline_path)
    assert "stale=1" in stale.stdout
    pruned = _baseline_command("prune", project, baseline_path)
    assert pruned.returncode == 0
    assert json.loads(baseline_path.read_text(encoding="utf-8"))["entries"] == []


def test_partial_updates_keep_additions_unverified_until_full_scan_then_prune(tmp_path: Path):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0
    first = project / "first.py"
    _write_test_secret(first, "first-partial-secret-value-1234")
    single_update = _baseline_command("update", first, baseline_path)
    after_single = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert single_update.returncode == 0
    assert after_single["unverified_entries"] == after_single["entries"]

    second = nested / "second.py"
    _write_test_secret(second, "second-partial-secret-value-5678")
    subdir_update = _baseline_command("update", nested, baseline_path)
    after_subdir = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert subdir_update.returncode == 0
    assert set(after_single["unverified_entries"]) < set(after_subdir["unverified_entries"])
    assert set(after_subdir["unverified_entries"]) == set(after_subdir["entries"])

    full_update = _baseline_command("update", project, baseline_path)
    assert full_update.returncode == 0
    assert "unverified_entries" not in json.loads(baseline_path.read_text(encoding="utf-8"))
    first.unlink()
    assert "stale=1" in _baseline_command("audit", project, baseline_path).stdout
    assert _baseline_command("prune", project, baseline_path).returncode == 0
    final_entries = json.loads(baseline_path.read_text(encoding="utf-8"))["entries"]
    assert len(final_entries) == 1


def test_full_update_prunes_verified_deletion_but_preserves_ignored_unverified(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    normal = project / "normal.py"
    _write_test_secret(normal, "normal-secret-value-9876")
    (project / ".gitignore").write_text("ignored.py\n", encoding="utf-8", newline="\n")
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0

    ignored = project / "ignored.py"
    _write_test_secret(ignored, "ignored-secret-value-5432")
    assert _baseline_command("update", ignored, baseline_path).returncode == 0
    protected = set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    assert len(protected) == 1

    normal.unlink()
    updated = _baseline_command("update", project, baseline_path)
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert updated.returncode == 0
    assert "removed/stale=1, unverified=1" in updated.stdout
    assert set(payload["entries"]) == protected
    assert set(payload["unverified_entries"]) == protected
    assert _baseline_command("prune", project, baseline_path).returncode == 2


def test_baseline_create_update_audit_unchanged_target_keeps_fingerprint(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    sample_secret = "sample-secret-value-1234"  # promptrecon: allow
    (target / "settings.py").write_text(f'api_key = "{sample_secret}"\n')  # promptrecon: allow
    baseline_path = tmp_path / "baseline.json"

    created = _baseline_command("create", target, baseline_path)
    assert created.returncode == 0
    original_entries = json.loads(baseline_path.read_text())["entries"]
    assert len(original_entries) == 1

    updated = _baseline_command("update", target, baseline_path)
    assert updated.returncode == 0
    assert json.loads(baseline_path.read_text())["entries"] == original_entries
    assert "active/retained=1" in updated.stdout
    assert "added=0" in updated.stdout
    assert "removed/stale=0" in updated.stdout

    audited = _baseline_command("audit", target, baseline_path)
    assert audited.returncode == 0
    assert "Baseline contains 1 fingerprint(s)" in audited.stdout
    assert "active=1, stale=0, new=0" in audited.stdout


def test_baseline_update_retains_active_adds_new_and_removes_stale(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    retained_secret = "retained-secret-value-1234"  # promptrecon: allow
    removed_secret = "removed-secret-value-1234"  # promptrecon: allow
    added_secret = "added-secret-value-1234"  # promptrecon: allow
    (target / "retained.py").write_text(f'api_key = "{retained_secret}"\n')  # promptrecon: allow
    removed_file = target / "removed.py"
    removed_file.write_text(f'api_key = "{removed_secret}"\n')  # promptrecon: allow
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", target, baseline_path).returncode == 0

    removed_file.unlink()
    (target / "added.py").write_text(f'api_key = "{added_secret}"\n')  # promptrecon: allow
    updated = _baseline_command("update", target, baseline_path)

    assert updated.returncode == 0
    assert "active/retained=1, added=1, removed/stale=1" in updated.stdout
    assert len(json.loads(baseline_path.read_text())["entries"]) == 2
    assert _baseline_command("audit", target, baseline_path).returncode == 0


def test_baseline_prune_drops_stale_without_adding_new_findings(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    old_secret = "old-secret-value-123456"  # promptrecon: allow
    new_secret = "new-secret-value-123456"  # promptrecon: allow
    old_file = target / "old.py"
    old_file.write_text(f'api_key = "{old_secret}"\n')  # promptrecon: allow
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", target, baseline_path).returncode == 0

    old_file.unlink()
    (target / "new.py").write_text(f'api_key = "{new_secret}"\n')  # promptrecon: allow
    pruned = _baseline_command("prune", target, baseline_path)

    assert pruned.returncode == 0
    assert "Pruned 1 stale fingerprint(s)" in pruned.stdout
    assert "active/remaining=0" in pruned.stdout
    assert json.loads(baseline_path.read_text())["entries"] == []

    audited = _baseline_command("audit", target, baseline_path)
    assert audited.returncode == 1
    assert "active=0, stale=0, new=1" in audited.stdout


def test_baseline_diff_reports_changes_without_writing_file(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    active_secret = "active-secret-value-1234"  # promptrecon: allow
    stale_secret = "stale-secret-value-1234"  # promptrecon: allow
    added_secret = "added-secret-value-1234"  # promptrecon: allow
    (target / "active.py").write_text(f'api_key = "{active_secret}"\n')  # promptrecon: allow
    stale_file = target / "stale.py"
    stale_file.write_text(f'api_key = "{stale_secret}"\n')  # promptrecon: allow
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", target, baseline_path).returncode == 0
    before = baseline_path.read_bytes()

    stale_file.unlink()
    (target / "added.py").write_text(f'api_key = "{added_secret}"\n')  # promptrecon: allow
    diff = _baseline_command("diff", target, baseline_path)

    assert diff.returncode == 0
    assert "active=1, added=1, stale=1" in diff.stdout
    assert any(line.startswith("+ ") and len(line) == 14 for line in diff.stdout.splitlines())
    assert any(line.startswith("- ") and len(line) == 14 for line in diff.stdout.splitlines())
    assert baseline_path.read_bytes() == before


@pytest.mark.parametrize(
    ("kind", "action"),
    [
        (kind, action)
        for kind in ("live-symlink", "dangling-symlink", "hardlink", "fifo", "directory")
        for action in ("create", "create-force", "update", "prune")
    ],
)
def test_baseline_writer_refuses_unsafe_targets_for_all_write_actions(
    tmp_path: Path, kind: str, action: str
):
    target = tmp_path / "target.json"
    outside = tmp_path / "outside.json"
    outside.write_text("preserve this file\n", encoding="utf-8", newline="\n")
    try:
        if kind == "live-symlink":
            target.symlink_to(outside)
        elif kind == "dangling-symlink":
            target.symlink_to(tmp_path / "missing.json")
        elif kind == "hardlink":
            os.link(outside, target)
        elif kind == "fifo":
            if os.name == "nt" or not hasattr(os, "mkfifo"):
                pytest.skip("FIFO files are not available")
            os.mkfifo(target)
        else:
            target.mkdir()
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"cannot create {kind}: {exc}")

    force = action != "create"
    with pytest.raises(ValueError, match="unsafe baseline target"):
        write_baseline_entries(target, ["a" * 64], force=force)

    if kind == "live-symlink":
        assert target.is_symlink() and target.resolve() == outside.resolve()
        assert outside.read_text(encoding="utf-8") == "preserve this file\n"
    elif kind == "dangling-symlink":
        assert target.is_symlink()
    elif kind == "hardlink":
        assert os.stat(target).st_nlink > 1
        assert outside.read_text(encoding="utf-8") == "preserve this file\n"
    elif kind == "fifo":
        assert stat.S_ISFIFO(target.lstat().st_mode)
    else:
        assert target.is_dir()


@pytest.mark.skipif(os.name == "nt", reason="Windows symlink creation may require elevated privileges")
def test_baseline_read_actions_and_scan_accept_symlinked_baselines(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    (target / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    real_baseline = tmp_path / "real-baseline.json"
    write_baseline_entries(real_baseline, [])
    baseline_link = tmp_path / "baseline-link.json"
    baseline_link.symlink_to(real_baseline)

    audit = _baseline_command("audit", target, baseline_link)
    diff = _baseline_command("diff", target, baseline_link)
    scan = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(target), "--baseline", str(baseline_link)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert audit.returncode == 0
    assert diff.returncode == 0
    assert scan.returncode == 0
    assert baseline_link.is_symlink()


@pytest.mark.parametrize("action", ["audit", "prune", "diff"])
def test_baseline_read_actions_require_existing_file(action: str, tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    baseline_path = tmp_path / "missing.json"

    result = _baseline_command(action, target, baseline_path)

    assert result.returncode == 2
    assert f"baseline does not exist: {baseline_path}" in result.stderr
    assert not baseline_path.exists()


def test_load_baseline_can_require_a_path():
    with pytest.raises(ValueError, match="baseline does not exist: None"):
        load_baseline(None, require_exists=True)


def test_atomic_baseline_writes_preserve_permissions_and_unique_entries(tmp_path: Path):
    path = tmp_path / "nested" / "baseline.json"
    entries = ["b" * 64, "a" * 64, "b" * 64]
    write_baseline_entries(path, entries)
    assert json.loads(path.read_text())["entries"] == ["a" * 64, "b" * 64]

    path.chmod(0o640)
    expected_mode = stat.S_IMODE(path.stat().st_mode)
    finding = Finding("demo", "a.py", 1, Severity.HIGH, 1.0, "[REDACTED]", "c" * 64)
    write_baseline(path, [finding], force=True)
    assert stat.S_IMODE(path.stat().st_mode) == expected_mode
    if os.name != "nt":
        assert expected_mode == 0o640

    write_baseline_entries(path, ["d" * 64], force=True)
    assert stat.S_IMODE(path.stat().st_mode) == expected_mode


def test_atomic_baseline_write_cleans_temp_file_after_replace_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "baseline.json"
    write_baseline_entries(path, ["a" * 64])
    before = path.read_bytes()

    def fail_replace(_source: object, _destination: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(baseline_module.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        write_baseline_entries(path, ["b" * 64], force=True)

    assert path.read_bytes() == before
    assert list(tmp_path.glob("tmp*")) == []


@pytest.mark.parametrize("action", ["create", "update", "audit", "prune", "diff"])
def test_baseline_commands_do_not_write_after_incomplete_scan(
    action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    baseline_path = tmp_path / "baseline.json"
    if action in ("audit", "prune", "diff"):
        write_baseline_entries(baseline_path, ["a" * 64])
    before = baseline_path.read_bytes() if baseline_path.exists() else None
    monkeypatch.setattr(cli_module, "_scan", lambda _args, *, use_baseline=True: ScanResult(errors=["cannot read sample.py"]))
    args = argparse.Namespace(action=action, baseline=str(baseline_path), force=False)

    result = cli_module.cmd_baseline(args)

    captured = capsys.readouterr()
    assert result == 2
    assert "Prompt-Recon error: cannot read sample.py" in captured.err
    assert (baseline_path.read_bytes() if baseline_path.exists() else None) == before


def test_baseline_prune_staged_refuses_without_changing_full_scope_baseline(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_baseline_test_repo(repo)
    _write_test_secret(repo / "first.py")
    _write_test_secret(repo / "second.py", "another-secret-value-5678")

    created = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "create", "."],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    baseline = repo / ".promptrecon.baseline.json"
    before = baseline.read_bytes()
    pruned = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "prune", "--staged"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    audited = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "audit", "."],
        cwd=repo,
        capture_output=True,
        text=True,
    )

    assert created.returncode == 0
    assert len(json.loads(before)["entries"]) == 2
    assert pruned.returncode == 2
    assert "partial scan scope (staged)" in pruned.stderr
    assert baseline.read_bytes() == before
    assert audited.returncode == 0
    assert "active=2, stale=0, new=0" in audited.stdout


def test_baseline_prune_subdirectory_refuses_without_changing_full_scope_baseline(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_baseline_test_repo(repo)
    _write_test_secret(repo / "root.py")
    sub = repo / "sub"
    sub.mkdir()
    _write_test_secret(sub / "nested.py", "another-secret-value-5678")
    created = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "create", "."],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    baseline = repo / ".promptrecon.baseline.json"
    before = baseline.read_bytes()

    pruned = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "prune", "sub"],
        cwd=repo,
        capture_output=True,
        text=True,
    )

    assert created.returncode == 0
    assert pruned.returncode == 2
    assert "partial scan scope (subdirectory)" in pruned.stderr
    assert baseline.read_bytes() == before


def test_baseline_non_git_subdirectory_prune_refused_and_single_file_audit_matches(tmp_path: Path):
    demo = tmp_path / "demo"
    sub = demo / "sub"
    sub.mkdir(parents=True)
    _write_test_secret(demo / "a.py", "demo-secret-root-123456")
    _write_test_secret(sub / "b.py", "demo-secret-nested-5678")

    created = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "create", "."],
        cwd=demo,
        capture_output=True,
        text=True,
    )
    baseline = demo / ".promptrecon.baseline.json"
    before = baseline.read_bytes()
    payload = json.loads(before)

    pruned = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "prune", "sub"],
        cwd=demo,
        capture_output=True,
        text=True,
    )
    audited_single = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "audit", "sub/b.py"],
        cwd=demo,
        capture_output=True,
        text=True,
    )
    audited_sub = subprocess.run(
        [sys.executable, "-m", "promptrecon", "baseline", "audit", "sub"],
        cwd=demo,
        capture_output=True,
        text=True,
    )

    assert created.returncode == 0
    assert payload["version"] == 2
    assert payload["scope"] == {"type": "worktree", "target": "."}
    assert len(payload["entries"]) == 2
    assert pruned.returncode == 2
    assert "partial scan scope (subdirectory)" in pruned.stderr
    assert baseline.read_bytes() == before
    assert audited_single.returncode == 0
    assert "active=1, out_of_scope=1, new=0" in audited_single.stdout
    assert audited_sub.returncode == 0
    assert "active=1, out_of_scope=1, new=0" in audited_sub.stdout


def test_baseline_prune_refuses_single_file_and_history_scopes(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    single_file = target / "single.py"
    _write_test_secret(single_file)
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", target, baseline_path).returncode == 0
    before = baseline_path.read_bytes()

    single_prune = _baseline_command("prune", single_file, baseline_path)
    history_prune = _baseline_command("prune", target, baseline_path, "--history")

    assert single_prune.returncode == 2
    assert "partial scan scope (single-file)" in single_prune.stderr
    assert baseline_path.read_bytes() == before
    assert history_prune.returncode == 2
    assert "partial scan scope (history)" in history_prune.stderr
    assert baseline_path.read_bytes() == before


@pytest.mark.parametrize("stage_new_finding", [False, True], ids=["empty-index", "new-staged-finding"])
def test_baseline_update_staged_preserves_worktree_entries(
    tmp_path: Path, stage_new_finding: bool
):
    repo = tmp_path / "repo"
    _init_baseline_test_repo(repo)
    _write_test_secret(repo / "worktree.py")
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", repo, baseline_path, cwd=repo).returncode == 0
    original_entries = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])

    if stage_new_finding:
        _write_test_secret(repo / "staged.py", "staged-secret-value-56789")
        subprocess.run(["git", "add", "staged.py"], cwd=repo, check=True)

    updated = _baseline_command("update", repo, baseline_path, "--staged", cwd=repo)
    entries = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])

    assert updated.returncode == 0
    assert original_entries <= entries
    assert "Updated baseline (staged scope)" in updated.stdout
    assert "out_of_scope_preserved=1" in updated.stdout
    assert len(entries) == len(original_entries) + int(stage_new_finding)
    assert f"added={int(stage_new_finding)}" in updated.stdout


def test_baseline_update_single_file_preserves_entries_from_other_files(tmp_path: Path):
    target = tmp_path / "sample"
    target.mkdir()
    _write_test_secret(target / "other.py")
    single_file = target / "single.py"
    single_file.write_text("value = 1\n", encoding="utf-8")
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", target, baseline_path).returncode == 0
    original_entries = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])
    _write_test_secret(single_file, "new-single-secret-value-5678")

    updated = _baseline_command("update", single_file, baseline_path)
    entries = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])

    assert updated.returncode == 0
    assert original_entries < entries
    assert "Updated baseline (single-file scope)" in updated.stdout
    assert "out_of_scope_preserved=1" in updated.stdout
    assert "added=1" in updated.stdout


def test_baseline_audit_staged_reports_out_of_scope_entries(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_baseline_test_repo(repo)
    _write_test_secret(repo / "worktree.py")
    baseline_path = tmp_path / "baseline.json"
    assert _baseline_command("create", repo, baseline_path, cwd=repo).returncode == 0

    audited = _baseline_command("audit", repo, baseline_path, "--staged", cwd=repo)

    assert audited.returncode == 0
    assert "out_of_scope=1, new=0" in audited.stdout
    assert "stale=" not in audited.stdout


def test_config_loads_data_only_rule(tmp_path: Path):
    config = tmp_path / ".promptrecon.toml"
    config.write_text('''[scan]\nexclude = ["generated/"]\n\n[[rule]]\nid = "internal"\ndescription = "internal token"\npattern = "int_[A-Za-z0-9]{8,}"\nseverity = "high"\n''')
    loaded = load_config(config)
    assert loaded.excludes == ("generated/",)
    assert loaded.rules[0].id == "internal"


def test_config_accepts_utf8_bom(tmp_path: Path):
    config = tmp_path / ".promptrecon.toml"
    config.write_bytes(b"\xef\xbb\xbf[scan]\nexclude = [\"generated/\"]\n")
    assert load_config(config).excludes == ("generated/",)


@pytest.mark.parametrize("kind", ["fifo", "fifo-symlink", "socket", "dangling", "directory"])
def test_cli_config_special_files_fail_without_blocking(tmp_path: Path, kind: str):
    if kind.startswith("fifo") and (os.name == "nt" or not hasattr(os, "mkfifo")):
        pytest.skip("FIFOs are unavailable")
    if kind == "socket" and (os.name == "nt" or not hasattr(socket, "AF_UNIX")):
        pytest.skip("Unix sockets are unavailable")
    base_dir = Path(tempfile.mkdtemp(prefix="pr", dir="/tmp")) if kind == "socket" else tmp_path
    config = base_dir / ".promptrecon.toml"
    if kind.startswith("fifo"):
        os.mkfifo(config)
        if kind == "fifo-symlink":
            link = tmp_path / "config-link"
            link.symlink_to(config)
            config = link
    elif kind == "socket":
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(config))
    elif kind == "dangling":
        try:
            config.symlink_to(tmp_path / "missing-config")
        except (OSError, NotImplementedError):
            pytest.skip("symlinks are unavailable")
    else:
        config.mkdir()

    commands = [
        ["doctor", str(base_dir), "--config", str(config)],
        ["rules", "list", "--config", str(config)],
        ["scan", str(base_dir), "--config", str(config)],
        ["baseline", "create", str(base_dir), "--config", str(config)],
    ]
    try:
        for command in commands:
            result = subprocess.run(
                [sys.executable, "-m", "promptrecon", *command],
                cwd=tmp_path, capture_output=True, text=True, timeout=5,
            )
            assert result.returncode == 2, (command, result.stdout, result.stderr)
    finally:
        if kind == "socket":
            sock.close()
            config.unlink(missing_ok=True)
            base_dir.rmdir()


def test_regular_config_symlink_works_across_cli_commands(tmp_path: Path):
    config = tmp_path / "real.toml"
    config.write_text("[scan]\nexclude = [\"generated/\"]\n", encoding="utf-8", newline="\n")
    link = tmp_path / ".promptrecon.toml"
    try:
        link.symlink_to(config)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable")
    for command in (
        ["doctor", str(tmp_path)],
        ["rules", "list"],
        ["scan", str(tmp_path)],
        ["baseline", "create", str(tmp_path)],
    ):
        result = subprocess.run(
            [sys.executable, "-m", "promptrecon", *command],
            cwd=tmp_path, capture_output=True, text=True, timeout=5,
        )
        assert result.returncode == 0, (command, result.stdout, result.stderr)


@pytest.mark.parametrize("filename", [".gitignore", ".promptignore"])
def test_doctor_preflights_ignore_rules(tmp_path: Path, filename: str):
    (tmp_path / filename).write_text("[z-a]\n", encoding="utf-8", newline="\n")
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "doctor", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2
    assert "[ERROR] Ignore configuration" in result.stdout


def test_doctor_rejects_nonregular_ignore_file(tmp_path: Path):
    if os.name == "nt" or not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs are unavailable")
    os.mkfifo(tmp_path / ".gitignore")
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "doctor", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2
    assert "[ERROR] Ignore configuration" in result.stdout


def test_scan_reports_invalid_ignore_rules_cleanly(tmp_path: Path):
    (tmp_path / ".promptignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_doctor_preflights_scan_excludes(tmp_path: Path):
    (tmp_path / ".promptrecon.toml").write_text(
        "[scan]\nexclude = [\"[z-a]\"]\n", encoding="utf-8", newline="\n"
    )
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "doctor", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2
    assert "[ERROR] Ignore configuration" in result.stdout


def test_config_rejects_invalid_values(tmp_path: Path):
    cases = [
        "[scan]\nexclude = \"nope\"\n",
        "[scan]\nmax_file_size = 0\n",
        "[[rule]]\nid = \"bad\"\ndescription = \"bad\"\npattern = \"[\"\n",
        "not = [valid",
    ]
    for index, content in enumerate(cases):
        path = tmp_path / f"bad-{index}.toml"
        path.write_text(content)
        with pytest.raises(ValueError):
            load_config(path)
    assert load_config(tmp_path / "missing.toml").max_file_size > 0
    for index, content in enumerate(
        ["scan = \"nope\"\n", "[scan]\ndisable_rules = \"nope\"\n", "[[rule]]\n"]
    ):
        path = tmp_path / f"bad-extra-{index}.toml"
        path.write_text(content)
        with pytest.raises(ValueError):
            load_config(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("secret_group", "3"),
        ("secret_group", "-1"),
        ("secret_group", "true"),
        ("pattern", '".*"'),
        ("confidence", "1.5"),
        ("confidence", "nan"),
        ("confidence", "inf"),
        ("confidence", "true"),
        ("id", '""'),
        ("description", '"  "'),
    ],
)
def test_config_strictly_rejects_invalid_custom_rules(tmp_path: Path, field: str, value: str):
    values = {
        "id": '"valid_id"',
        "description": '"Valid description"',
        "pattern": '"TOKEN-[A-Z]+"',
        "severity": '"medium"',
        "confidence": "0.8",
        "secret_group": "unset",
    }
    values[field] = value
    path = tmp_path / "strict.toml"
    path.write_text(
        "[[rule]]\n"
        + "".join(f"{key} = {item}\n" for key, item in values.items() if item != "unset"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_config(path)


def test_config_rejects_boolean_max_size_and_duplicate_custom_ids(tmp_path: Path):
    for index, contents in enumerate(("[scan]\nmax_file_size = true\n", '''
[[rule]]
id = "same"
description = "one"
pattern = "ONE"
[[rule]]
id = "same"
description = "two"
pattern = "TWO"
''')):
        path = tmp_path / f"strict-{index}.toml"
        path.write_text(contents, encoding="utf-8")
        with pytest.raises(ValueError):
            load_config(path)


def test_scan_worktree_stats_oversized_file_before_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "oversized.txt"
    target.write_text("x" * 101, encoding="utf-8")
    original_open = Path.open

    def guarded_open(path: Path, *args: object, **kwargs: object):
        if path == target:
            raise AssertionError("oversized file must not be opened")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    result = scan_worktree(
        ScanOptions(target, max_file_size=100), builtin_rules(), build_ignore_spec(tmp_path, ()),
    )
    assert result.skipped_files == 1
    assert result.scanned_files == 0
    assert not result.errors


def test_dense_matching_has_exact_lines_and_deduplicates_overlaps():
    content = "".join(f"TOKEN-{index:04d}\n" for index in range(500))
    rules = (
        Rule("token", "token marker", r"TOKEN-[0-9]{4}", Severity.HIGH),
        Rule("token_prefix", "token prefix", r"TOKEN-[0-9]{2}", Severity.MEDIUM),
    )
    started = time.perf_counter()
    matches = match_content(content, rules)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0
    assert len(matches) == 500
    assert [match.line for match in matches] == list(range(1, 501))
    assert all(match.rule.id == "token" for match in matches)


def test_ignore_spec_uses_gitwildmatch(tmp_path: Path):
    spec = build_ignore_spec(tmp_path, ["generated/"])
    assert spec.match_file("generated/nested/key.txt")
    assert not spec.match_file("src/key.txt")


def test_cli_sarif_and_exit_codes(tmp_path: Path):
    (tmp_path / "safe.py").write_text("x = 1\n")
    safe = subprocess.run([sys.executable, "-m", "promptrecon", "scan", str(tmp_path)], capture_output=True, text=True)
    assert safe.returncode == 0
    (tmp_path / "secret.py").write_text('api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n')  # promptrecon: allow
    report = tmp_path / "results.sarif"
    blocked = subprocess.run([sys.executable, "-m", "promptrecon", "scan", str(tmp_path), "--format", "sarif", "--output", str(report)], capture_output=True, text=True)
    assert blocked.returncode == 1
    assert "sk-proj" not in report.read_text()
    assert json.loads(report.read_text())["version"] == "2.1.0"


def test_patch_is_preview_only_by_default(tmp_path: Path):
    source = tmp_path / "settings.py"
    source.write_text('TOKEN = "secret-value-12345678"\n')  # promptrecon: allow
    preview = subprocess.run([sys.executable, "-m", "promptrecon", "patch", str(source), "--line", "1", "--env-var", "TOKEN"], capture_output=True, text=True)
    assert preview.returncode == 0
    assert source.read_text() == 'TOKEN = "secret-value-12345678"\n'  # promptrecon: allow
    assert "secret-value" not in preview.stdout


def test_core_scanning_guards_and_compatibility_adapters(tmp_path: Path):
    assert not is_scannable_bytes(b"a\0b", 10)
    assert not is_scannable_bytes(b"12345", 4)
    assert is_scannable_bytes(b"safe", 10)
    ignore = tmp_path / ".promptignore"
    ignore.write_text("ignored.txt\n")
    assert "ignored.txt" in load_ignore_patterns(str(ignore))
    assert should_ignore("nested/ignored.txt", ["ignored.txt"])
    assert should_ignore("/build/out.py", ["build/"])
    source = tmp_path / "source.py"
    source.write_text('api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n')  # promptrecon: allow
    assert scan_file(str(source), object())


def test_scan_worktree_filters_files_and_baseline(tmp_path: Path):
    (tmp_path / "secret.py").write_text('api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n')  # promptrecon: allow
    (tmp_path / "ignored.py").write_text('api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n')  # promptrecon: allow
    (tmp_path / ".gitignore").write_text("ignored.py\n")
    (tmp_path / "binary.bin").write_bytes(b"x\0y")
    (tmp_path / "large.txt").write_text("x" * 300)
    result = scan_worktree(ScanOptions(tmp_path, max_file_size=200), builtin_rules(), build_ignore_spec(tmp_path, ()))
    assert result.scanned_files >= 1
    assert result.skipped_files >= 2
    assert result.findings
    baseline_path = tmp_path / "baseline.json"
    write_baseline(baseline_path, result.findings)
    baseline_result = scan_worktree(
        ScanOptions(tmp_path, max_file_size=200), builtin_rules(), build_ignore_spec(tmp_path, ()), load_baseline(baseline_path)
    )
    assert not baseline_result.findings
    assert baseline_result.suppressed_findings


def test_cli_rejects_nonexistent_scan_target(tmp_path: Path):
    target = tmp_path / "missing"
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(target)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert f"scan target does not exist: {target}" in result.stderr


def test_scan_single_file_and_loads_parent_config(tmp_path: Path):
    config = tmp_path / ".promptrecon.toml"
    config.write_text(
        '''[scan]
exclude = ["clean.py", "secret.py"]

[[rule]]
id = "cfg_rule"
description = "test custom rule"
pattern = "CUSTOM_[A-Z0-9]{8}"
severity = "high"
'''
    )
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("value = 1\n")
    clean = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(clean_file)],
        capture_output=True,
        text=True,
    )
    assert clean.returncode == 0
    assert "Scanned 1 file(s)" in clean.stdout

    secret_file = tmp_path / "secret.py"
    secret_file.write_text('token = "CUSTOM_ABCDEFGH"\n')  # promptrecon: allow
    secret = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(secret_file)],
        capture_output=True,
        text=True,
    )
    assert secret.returncode == 1
    assert "cfg_rule" in secret.stdout
    assert "secret.py" in secret.stdout

    result = scan_worktree(
        ScanOptions(clean_file), builtin_rules(), build_ignore_spec(tmp_path, ["clean.py"])
    )
    assert result.scanned_files == 1


def test_unreadable_single_file_is_an_incomplete_scan(tmp_path: Path):
    source = tmp_path / "unreadable.py"
    source.write_text("value = 1\n")
    source.chmod(0)
    try:
        try:
            source.read_bytes()
        except PermissionError:
            pass
        else:
            pytest.skip("chmod 000 is readable for this user")

        scan = scan_worktree(
            ScanOptions(source), builtin_rules(), build_ignore_spec(tmp_path, ())
        )
        assert scan.errors

        cli = subprocess.run(
            [sys.executable, "-m", "promptrecon", "scan", str(source)],
            capture_output=True,
            text=True,
        )
        assert cli.returncode == 2
        assert "cannot read unreadable.py" in cli.stderr
        assert "No new secrets found." not in cli.stdout
    finally:
        source.chmod(0o600)


def test_scan_worktree_prunes_ignored_directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ignored = tmp_path / "ignored_dir"
    nested = ignored / "nested"
    nested.mkdir(parents=True)
    secret_file = nested / "secret.py"
    secret_file.write_text('api_key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n')  # promptrecon: allow
    (tmp_path / ".promptignore").write_text("ignored_dir/\n")
    (tmp_path / "visible.py").write_text("value = 1\n")

    original_is_file = Path.is_file
    checked_ignored_paths: list[Path] = []

    def record_ignored_is_file(path: Path) -> bool:
        try:
            path.relative_to(ignored)
        except ValueError:
            return original_is_file(path)
        checked_ignored_paths.append(path)
        return original_is_file(path)

    monkeypatch.setattr(Path, "is_file", record_ignored_is_file)
    result = scan_worktree(
        ScanOptions(tmp_path), builtin_rules(), build_ignore_spec(tmp_path, ())
    )
    assert not checked_ignored_paths
    assert not result.findings


def _isolate_baseline_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _baseline_git(path: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=path,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("partial_source", ["single-file", "subdirectory", "staged", "history"])
def test_uninitialized_partial_update_can_be_upgraded_by_full_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, partial_source: str
):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    source = nested / "partial.py"
    _write_test_secret(source)
    baseline_path = project / ".promptrecon.baseline.json"
    _isolate_baseline_git(monkeypatch)
    _baseline_git(project, "init", "-q")
    options: tuple[str, ...] = ()
    cwd = None
    if partial_source in {"staged", "history"}:
        if partial_source == "staged":
            _baseline_git(project, "add", "nested/partial.py")
            options = ("--staged",)
            cwd = project
        else:
            _baseline_git(project, "add", "nested/partial.py")
            _baseline_git(project, "-c", "user.name=Prompt Recon", "-c", "user.email=promptrecon@example.invalid", "commit", "-qm", "fixture")
            options = ("--history",)
            cwd = project
    elif partial_source == "single-file":
        source = nested / "partial.py"
    else:
        source = nested

    partial = _baseline_command("update", source, baseline_path, *options, cwd=cwd)
    assert partial.returncode == 0, partial.stderr
    first_payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert "scope" not in first_payload
    assert first_payload.get("config_fingerprint") is None

    full = _baseline_command("update", project, baseline_path, cwd=cwd)
    assert full.returncode == 0, full.stderr
    upgraded = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert upgraded["scope"] == {"type": "worktree", "target": "."}
    assert upgraded["config_fingerprint"]
    assert "unverified_entries" not in upgraded

    stable_entries = set(upgraded["entries"])
    stable_config = upgraded["config_fingerprint"]
    for action in ("update", "audit", "diff", "update"):
        result = _baseline_command(action, project, baseline_path, cwd=cwd)
        assert result.returncode == 0, result.stderr
        current = json.loads(baseline_path.read_text(encoding="utf-8"))
        assert set(current["entries"]) == stable_entries
        assert "unverified_entries" not in current
        assert current["scope"] == {"type": "worktree", "target": "."}
        assert current["config_fingerprint"] == stable_config


def test_partial_unverified_entry_survives_full_migration_until_observed_then_prunes(
    tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch
):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    hidden = nested / "hidden.py"
    _write_test_secret(hidden)
    baseline_path = project / ".promptrecon.baseline.json"
    _isolate_baseline_git(monkeypatch)
    _baseline_git(project, "init", "-q")

    partial_args = cli_module.build_parser().parse_args(
        ["baseline", "update", str(nested), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(partial_args) == 0
    protected = set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    assert len(protected) == 1
    assert cli_module.cmd_baseline(partial_args) == 0
    capsys.readouterr()
    assert set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"]) == protected

    ignore_path = project / ".promptignore"
    ignore_path.write_text("nested/hidden.py\n", encoding="utf-8", newline="\n")
    full_args = cli_module.build_parser().parse_args(
        ["baseline", "update", str(project), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(full_args) == 0
    migrated = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected <= set(migrated["entries"])
    assert protected <= set(migrated["unverified_entries"])
    for action in ("update", "audit", "diff", "update"):
        args = cli_module.build_parser().parse_args(
            ["baseline", action, str(project), "--baseline", str(baseline_path)]
        )
        assert cli_module.cmd_baseline(args) == 0
        assert protected <= set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    prune_args = cli_module.build_parser().parse_args(
        ["baseline", "prune", str(project), "--baseline", str(baseline_path)]
    )
    with pytest.raises(ValueError, match="configuration changed or files could not be verified"):
        cli_module.cmd_baseline(prune_args)

    ignore_path.unlink()
    assert cli_module.cmd_baseline(full_args) == 0
    promoted = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected <= set(promoted["entries"])
    assert not (protected & set(promoted.get("unverified_entries", [])))
    hidden.unlink()
    audit_args = cli_module.build_parser().parse_args(
        ["baseline", "audit", str(project), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(audit_args) == 0
    assert "stale=1" in capsys.readouterr().out
    assert cli_module.cmd_baseline(prune_args) == 0
    capsys.readouterr()


def test_layered_ignore_precedence_and_root_anchoring(tmp_path: Path):
    from promptrecon.core import read_worktree_ignore_file_texts

    (tmp_path / "src" / "deep").mkdir(parents=True)
    (tmp_path / "other").mkdir()
    (tmp_path / ".gitignore").write_text("!keep.env\nblocked/\n", encoding="utf-8", newline="\n")
    (tmp_path / "src" / ".gitignore").write_text("/local.env\nkeep.env\n", encoding="utf-8", newline="\n")
    (tmp_path / "src" / ".promptignore").write_text("!keep.env\n", encoding="utf-8", newline="\n")
    (tmp_path / "src" / "deep" / ".gitignore").write_text("keep.env\n", encoding="utf-8", newline="\n")
    (tmp_path / "blocked" / "child").mkdir(parents=True)
    (tmp_path / "blocked" / ".gitignore").write_text("!keep.env\n", encoding="utf-8", newline="\n")

    matcher = build_ignore_spec(tmp_path, (), ignore_file_texts=read_worktree_ignore_file_texts(tmp_path))
    assert matcher.match_file("src/local.env")
    assert not matcher.match_file("other/local.env")
    assert not matcher.match_file("local.env")
    assert not matcher.match_file("src/keep.env")  # .promptignore overrides same-level .gitignore
    assert matcher.match_file("src/deep/keep.env")  # deeper rule overrides outer negation
    assert matcher.match_file("blocked/child/keep.env")  # ignored parents cannot be re-included

    wildcard_dir = tmp_path / "wild"
    wildcard_dir.mkdir()
    (wildcard_dir / ".gitignore").write_text("*\n!keep.env\n", encoding="utf-8", newline="\n")
    wild_matcher = build_ignore_spec(tmp_path, (), ignore_file_texts=read_worktree_ignore_file_texts(tmp_path))
    assert not wild_matcher.match_file("wild/")
    assert not wild_matcher.match_file("wild/keep.env")
    assert wild_matcher.match_file("wild/drop.env")


def test_ignore_bom_normalization_unicode_and_fingerprint(tmp_path: Path):
    from promptrecon.cli import _config_fingerprint
    from promptrecon.core import read_worktree_ignore_file_texts

    nested = tmp_path / "資料"
    nested.mkdir()
    for directory in (tmp_path, nested):
        for name in (".gitignore", ".promptignore"):
            (directory / name).write_text("\ufeff秘密.env\r規則.env\r\n", encoding="utf-8", newline="")
    texts = read_worktree_ignore_file_texts(tmp_path)
    assert texts[".gitignore"].startswith("秘密.env\n")
    assert texts["資料/.promptignore"].startswith("秘密.env\n")
    assert normalize_ignore_text("\ufeffx\r\ny\rz") == "x\ny\nz"
    matcher = build_ignore_spec(tmp_path, (), ignore_file_texts=texts)
    assert matcher.match_file("資料/秘密.env")
    assert not matcher.match_file("資料/普通.env")
    config = load_config(tmp_path / "missing.toml")
    clean_texts = {name: text for name, text in texts.items()}
    bom_texts = {name: "\ufeff" + text for name, text in clean_texts.items()}
    assert _config_fingerprint(config, tmp_path, bom_texts) == _config_fingerprint(config, tmp_path, clean_texts)


def test_nested_ignore_fingerprint_change_protects_baseline(tmp_path: Path):
    project = tmp_path / "project"
    nested = project / "src"
    nested.mkdir(parents=True)
    _write_test_secret(nested / "sample.py")
    ignore = nested / ".gitignore"
    ignore.write_text("first.env\n", encoding="utf-8", newline="\n")
    baseline_path = project / ".promptrecon.baseline.json"
    assert _baseline_command("create", project, baseline_path).returncode == 0
    original = set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])
    (nested / "sample.py").unlink()
    ignore.write_text("second.env\n", encoding="utf-8", newline="\n")
    before = baseline_path.read_bytes()
    refused = _baseline_command("prune", project, baseline_path)
    assert refused.returncode == 2
    assert baseline_path.read_bytes() == before
    updated = _baseline_command("update", project, baseline_path)
    assert updated.returncode == 0
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert original <= set(payload["entries"])
    assert original <= set(payload.get("unverified_entries", []))


@pytest.mark.parametrize("kind", ["invalid", "fifo"])
def test_doctor_preflights_nested_ignore_files(tmp_path: Path, kind: str):
    if kind == "fifo" and (os.name == "nt" or not hasattr(os, "mkfifo")):
        pytest.skip("FIFOs are unavailable")
    nested = tmp_path / "src"
    nested.mkdir()
    if kind == "invalid":
        (nested / ".gitignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    else:
        os.mkfifo(nested / ".gitignore")
    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "doctor", str(tmp_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 2
    assert "[ERROR] Ignore configuration" in result.stdout


def test_v1_2_baseline_loader_rejects_unsafe_files_and_preserves_safe_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    if os.name != "nt" and hasattr(os, "mkfifo"):
        fifo = tmp_path / "baseline.fifo"
        os.mkfifo(fifo)
        fifo_link = tmp_path / "baseline-fifo-link"
        fifo_link.symlink_to(fifo)
        project = tmp_path / "project"
        project.mkdir()
        _baseline_git(project, "init", "-q")
        commands = (
            ["baseline", "update", str(project)],
            ["baseline", "prune", str(project)],
            ["baseline", "audit", str(project)],
            ["baseline", "diff", str(project)],
            ["doctor", str(project)],
            ["scan", str(project)],
        )
        for target in (fifo, fifo_link):
            for command in commands:
                completed = subprocess.run(
                    [sys.executable, "-m", "promptrecon", *command, "--baseline", str(target)],
                    cwd=project, capture_output=True, text=True, timeout=5,
                )
                assert completed.returncode == 2, (command, completed.stdout, completed.stderr)

    dangling = tmp_path / "dangling-baseline"
    try:
        dangling.symlink_to(tmp_path / "absent-baseline")
    except (OSError, NotImplementedError):
        dangling = None
    if dangling is not None:
        with pytest.raises(ValueError, match="dangling symlink"):
            load_baseline(dangling)
    directory = tmp_path / "baseline-directory"
    directory.mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        load_baseline(directory)

    regular = tmp_path / "regular-baseline.json"
    regular.write_text('{"version": 2, "entries": []}\n', encoding="utf-8", newline="\n")
    regular_link = tmp_path / "regular-baseline-link"
    hardlink = tmp_path / "regular-baseline-hardlink"
    try:
        regular_link.symlink_to(regular)
        os.link(regular, hardlink)
    except (OSError, NotImplementedError):
        regular_link = None
        hardlink = None
    if regular_link is not None:
        assert load_baseline(regular_link).entries == frozenset()
    if hardlink is not None:
        assert load_baseline(hardlink).entries == frozenset()

    real_open = baseline_module.os.open
    monkeypatch.setattr(
        baseline_module.os, "open",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError("denied")),
    )
    with pytest.raises(ValueError, match="permission denied"):
        load_baseline(regular)
    monkeypatch.setattr(baseline_module.os, "open", real_open)


def test_v1_2_baseline_loader_rejects_nonregular_descriptor_without_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    if not hasattr(os, "pipe"):
        pytest.skip("pipes are unavailable")
    path = tmp_path / "baseline.json"
    path.write_text('{"version": 2, "entries": []}\n', encoding="utf-8", newline="\n")
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(baseline_module.os, "open", lambda *_args, **_kwargs: read_fd)
    monkeypatch.setattr(
        baseline_module.os, "fdopen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("descriptor was read")),
    )
    with pytest.raises(ValueError, match="not a regular file"):
        load_baseline(path)
    os.close(write_fd)


@pytest.mark.parametrize("legacy_version", [1, 2], ids=["legacy-v1", "legacy-v2"])
def test_legacy_migration_preserves_explicitly_unverified_entries(
    tmp_path: Path, legacy_version: int, capsys
):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    verified_file = project / "verified.py"
    _write_test_secret(verified_file)
    verified_fp = scan_worktree(
        ScanOptions(root=project, project_root=project),
        builtin_rules(),
        build_ignore_spec(project, ()),
    ).findings[0].fingerprint
    newly_added = nested / "unverified.py"
    _write_test_secret(newly_added)
    ordinary_legacy = "d" * 64
    baseline_path = project / ".promptrecon.baseline.json"
    payload: dict[str, object] = {"version": legacy_version, "entries": [verified_fp, ordinary_legacy]}
    if legacy_version == 2:
        payload["scope"] = {"type": "worktree", "target": "."}
    baseline_path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")

    partial = cli_module.build_parser().parse_args(
        ["baseline", "update", str(nested), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(partial) == 0
    explicit = set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    assert len(explicit) == 1

    ignore_path = project / ".promptignore"
    ignore_path.write_text("nested/unverified.py\n", encoding="utf-8", newline="\n")
    full = cli_module.build_parser().parse_args(
        ["baseline", "update", str(project), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(full) == 0
    capsys.readouterr()
    migrated = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert migrated["version"] == 2
    assert set(migrated["entries"]) == {verified_fp, ordinary_legacy} | explicit
    assert set(migrated["unverified_entries"]) == explicit

    for action in ("audit", "diff"):
        check_args = cli_module.build_parser().parse_args(
            ["baseline", action, str(project), "--baseline", str(baseline_path)]
        )
        assert cli_module.cmd_baseline(check_args) == 0
        output = capsys.readouterr().out
        assert "stale=1, unverified=1" in output
        assert "active=1" in output

    assert cli_module.cmd_baseline(full) == 0
    capsys.readouterr()
    next_update = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert set(next_update["entries"]) == {verified_fp} | explicit
    assert set(next_update["unverified_entries"]) == explicit
    for action in ("update", "audit", "diff", "update"):
        repeat_args = cli_module.build_parser().parse_args(
            ["baseline", action, str(project), "--baseline", str(baseline_path)]
        )
        assert cli_module.cmd_baseline(repeat_args) == 0
        capsys.readouterr()
        repeated = json.loads(baseline_path.read_text(encoding="utf-8"))
        assert set(repeated["entries"]) == {verified_fp} | explicit
        assert set(repeated["unverified_entries"]) == explicit
    prune = cli_module.build_parser().parse_args(
        ["baseline", "prune", str(project), "--baseline", str(baseline_path)]
    )
    with pytest.raises(ValueError, match="configuration changed or files could not be verified"):
        cli_module.cmd_baseline(prune)

    ignore_path.unlink()
    assert cli_module.cmd_baseline(full) == 0
    observed = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert not (explicit & set(observed.get("unverified_entries", [])))
    newly_added.unlink()
    audit = cli_module.build_parser().parse_args(
        ["baseline", "audit", str(project), "--baseline", str(baseline_path)]
    )
    assert cli_module.cmd_baseline(audit) == 0
    assert "stale=1" in capsys.readouterr().out
    assert cli_module.cmd_baseline(prune) == 0
    capsys.readouterr()


@pytest.mark.parametrize("initial_state", ["create", "partial", "legacy-v1", "legacy-v2"])
def test_unverified_entries_remain_protected_until_a_full_scan_observes_them(
    tmp_path: Path, initial_state: str, monkeypatch: pytest.MonkeyPatch
):
    project = tmp_path / "project"
    nested = project / "nested"
    nested.mkdir(parents=True)
    _write_test_secret(project / "present.py")
    later = nested / "later.py"
    _write_test_secret(later)
    baseline_path = project / ".promptrecon.baseline.json"
    _isolate_baseline_git(monkeypatch)
    _baseline_git(project, "init", "-q")

    if initial_state == "create":
        later.unlink()
        assert _baseline_command("create", project, baseline_path).returncode == 0
        _write_test_secret(later)
        assert _baseline_command("update", later, baseline_path).returncode == 0
    elif initial_state.startswith("legacy"):
        version = int(initial_state[-1])
        old: dict[str, object] = {"version": version, "entries": ["e" * 64]}
        if version == 2:
            old["scope"] = {"type": "worktree", "target": "."}
        baseline_path.write_text(json.dumps(old), encoding="utf-8", newline="\n")
        assert _baseline_command("update", nested, baseline_path).returncode == 0
    else:
        assert _baseline_command("update", nested, baseline_path).returncode == 0

    protected = set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    assert len(protected) == 1
    (project / ".promptignore").write_text("nested/later.py\n", encoding="utf-8", newline="\n")
    for _ in range(2):
        assert _baseline_command("update", project, baseline_path).returncode == 0
        assert protected <= set(json.loads(baseline_path.read_text(encoding="utf-8"))["entries"])
        assert protected <= set(json.loads(baseline_path.read_text(encoding="utf-8"))["unverified_entries"])
    (project / ".promptignore").unlink()
    assert _baseline_command("update", project, baseline_path).returncode == 0
    promoted = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert protected <= set(promoted["entries"])
    assert not (protected & set(promoted.get("unverified_entries", [])))


def test_targeted_scan_and_doctor_ignore_unrelated_invalid_or_fifo_ignore_files(tmp_path: Path):
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "other" / "sub").mkdir(parents=True)
    (project / "pruned" / "deep").mkdir(parents=True)
    (project / ".promptrecon.toml").write_text("", encoding="utf-8", newline="\n")
    (project / ".gitignore").write_text("pruned/\n", encoding="utf-8", newline="\n")
    (project / "src" / ".gitignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    (project / "pruned" / "deep" / ".gitignore").write_text("[z-a]\n", encoding="utf-8", newline="\n")
    if os.name != "nt" and hasattr(os, "mkfifo"):
        (project / "fifo_dir").mkdir()
        os.mkfifo(project / "fifo_dir" / ".gitignore")
    (project / "other" / ".gitignore").write_text("*.env\n!keep.env\n", encoding="utf-8", newline="\n")
    secret_line = "SERVICE_API_KEY=" + '"' + "TargetedSecret_" + "12345678" + '"\n'
    (project / "other" / "keep.env").write_text(secret_line, encoding="utf-8", newline="\n")
    (project / "other" / "sub" / "ignored.env").write_text(secret_line, encoding="utf-8", newline="\n")
    (project / "pruned" / "deep" / "direct.env").write_text(secret_line, encoding="utf-8", newline="\n")

    single = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project / "other" / "sub" / "ignored.env"), "--format", "json", "--output", "-"],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert single.returncode == 1, single.stderr
    assert [item["path"] for item in json.loads(single.stdout)["findings"]] == ["other/sub/ignored.env"]

    pruned_single = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project / "pruned" / "deep" / "direct.env"), "--format", "json", "--output", "-"],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert pruned_single.returncode == 1, pruned_single.stderr
    assert [item["path"] for item in json.loads(pruned_single.stdout)["findings"]] == ["pruned/deep/direct.env"]

    subdir = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project / "other"), "--format", "json", "--output", "-"],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert subdir.returncode == 1, subdir.stderr
    assert [item["path"] for item in json.loads(subdir.stdout)["findings"]] == ["other/keep.env"]

    pruned_subdir = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project / "pruned" / "deep")],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert pruned_subdir.returncode == 0, pruned_subdir.stderr

    for doctor_target in (project / "other" / "keep.env", project / "other"):
        doctor = subprocess.run(
            [sys.executable, "-m", "promptrecon", "doctor", str(doctor_target)],
            cwd=tmp_path, capture_output=True, text=True, timeout=5,
        )
        assert doctor.returncode == 0, doctor.stdout + doctor.stderr
        assert "[OK] Ignore configuration: valid" in doctor.stdout

    full_scan = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert full_scan.returncode == 2
    full_doctor = subprocess.run(
        [sys.executable, "-m", "promptrecon", "doctor", str(project)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert full_doctor.returncode == 2
    assert "[ERROR] Ignore configuration" in full_doctor.stdout


@pytest.mark.parametrize("ignore_name", [".gitignore", ".promptignore"])
def test_report_output_protects_nested_ignore_files_without_creating_directories(
    tmp_path: Path, ignore_name: str
):
    project = tmp_path / "project"
    sub = project / "sub"
    sub.mkdir(parents=True)
    (sub / "clean.py").write_text("x = 1\n", encoding="utf-8", newline="\n")

    # 1. Nonexistent file inside existing subdir
    missing = sub / ignore_name
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(missing)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 2
    assert not missing.exists()

    # 2. Nonexistent multi-level subdir: refused without creating empty parent directories
    nested_missing = project / "future" / "deep" / ignore_name
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(nested_missing)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 2
    assert not (project / "future").exists()

    # 3. Path alias with ..
    alias = project / "sub" / ".." / "sub" / ignore_name
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(alias)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 2
    assert not missing.exists()

    # 4. Existing empty and non-empty nested ignore files
    missing.write_text("", encoding="utf-8", newline="\n")
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(missing)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 2
    assert missing.read_text(encoding="utf-8") == ""

    missing.write_text("*.tmp\n", encoding="utf-8", newline="\n")
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(missing)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 2
    assert missing.read_text(encoding="utf-8") == "*.tmp\n"

    # 5. Symlinked parent directory outside project pointing into project/sub
    outside_link = tmp_path / "outside-link"
    try:
        outside_link.symlink_to(sub, target_is_directory=True)
    except (OSError, NotImplementedError):
        outside_link = None
    if outside_link is not None:
        via_link = outside_link / "new_child" / ignore_name
        res = subprocess.run(
            [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(via_link)],
            cwd=tmp_path, capture_output=True, text=True, timeout=5,
        )
        assert res.returncode == 2
        assert not (sub / "new_child").exists()

    # 6. Ordinary report outside the project still succeeds
    outside_report = tmp_path / "outside-report.json"
    res = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(outside_report)],
        cwd=tmp_path, capture_output=True, text=True, timeout=5,
    )
    assert res.returncode == 0
    assert outside_report.is_file()


def test_full_scan_pipeline_compiles_layered_ignores_linearly_without_rebuilding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import pathspec as pathspec_module

    project = tmp_path / "mono"
    project.mkdir()
    (project / ".promptrecon.toml").write_text("", encoding="utf-8", newline="\n")
    (project / ".gitignore").write_text("*.log\n", encoding="utf-8", newline="\n")
    count = 60
    for index in range(count):
        sub = project / f"pkg_{index:03d}"
        sub.mkdir()
        (sub / ".gitignore").write_text(f"ignored_{index}.tmp\n", encoding="utf-8", newline="\n")
        (sub / "app.py").write_text("value = 1\n", encoding="utf-8", newline="\n")

    compile_calls = 0
    real_from_lines = pathspec_module.GitIgnoreSpec.from_lines

    def counting_from_lines(*args, **kwargs):
        nonlocal compile_calls
        compile_calls += 1
        return real_from_lines(*args, **kwargs)

    monkeypatch.setattr(pathspec_module.GitIgnoreSpec, "from_lines", classmethod(lambda cls, *a, **k: counting_from_lines(*a, **k)))

    # Full CLI scan pipeline: 1 base spec + 1 root .gitignore + 60 nested .gitignore = 62 (O(n), zero rebuilds)
    args = argparse.Namespace(
        directory=str(project), path=None, config=None, baseline=None, staged=False,
        history=False, ref="--all", rules_dir=None,
    )
    result, _ = cli_module._scan_with_rules(args)
    assert result.scanned_files == 1 + count * 2
    assert compile_calls == 1 + 1 + count

    # Full doctor preflight: same linear 1 + 1 + 60 = 62
    compile_calls = 0
    doctor_args = argparse.Namespace(path=str(project), config=None, baseline=None)
    assert cli_module.cmd_doctor(doctor_args) == 0
    assert compile_calls == 1 + 1 + count

    # Targeted subdirectory scan: only 1 base + 1 root + 1 target dir = 3 (59 sibling dirs untouched)
    compile_calls = 0
    sub_args = argparse.Namespace(
        directory=str(project / "pkg_005"), path=None, config=None, baseline=None, staged=False,
        history=False, ref="--all", rules_dir=None,
    )
    sub_result, _ = cli_module._scan_with_rules(sub_args)
    assert sub_result.scanned_files == 2
    assert compile_calls == 3


def test_staged_and_worktree_fingerprints_ignore_pruned_nested_text_changes(tmp_path: Path):
    import subprocess as subprocess_module

    from promptrecon.config import Config

    project = tmp_path / "project"
    project.mkdir()
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def git(*args: str) -> None:
        result = subprocess_module.run(
            ["git", "-c", "core.fsmonitor=false", *args],
            cwd=project, env=env, capture_output=True, check=False,
        )
        assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")

    git("init", "-q", "-b", "main")
    git("config", "user.name", "Prompt Recon Test")
    git("config", "user.email", "promptrecon@example.invalid")
    (project / ".promptignore").write_text("bad/\n", encoding="utf-8", newline="\n")
    (project / "bad").mkdir()
    nested = project / "bad" / ".promptignore"
    nested.write_text("first-rule\n", encoding="utf-8", newline="\n")
    git("add", "-f", ".promptignore", "bad/.promptignore")
    git("commit", "-qm", "add layered ignores")

    config = Config()

    def fingerprints() -> tuple[str, str]:
        work_args = argparse.Namespace(
            directory=str(project), path=None, config=None, baseline=None, staged=False,
            history=False, ref="--all", rules_dir=None,
        )
        cli_module._scan_with_rules(work_args, use_baseline=False)
        staged_args = argparse.Namespace(
            directory=str(project), path=None, config=None, baseline=None, staged=True,
            history=False, ref="--all", rules_dir=None,
        )
        cli_module._scan_with_rules(staged_args, use_baseline=False)
        assert set(staged_args._scan_ignore_texts) == {".promptignore"}
        return (
            cli_module._config_fingerprint(config, project, work_args._scan_ignore_texts),
            cli_module._config_fingerprint(staged_args._scan_config, project, staged_args._scan_ignore_texts),
        )

    first = fingerprints()
    assert first[0] == first[1]
    nested.write_text("[z-a]\n", encoding="utf-8", newline="\n")
    git("add", "-f", "bad/.promptignore")
    second = fingerprints()
    assert second == first


def test_directory_ignore_paths_rejected_across_scan_and_doctor_scopes(tmp_path: Path):
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def invoke(project: Path, command: str, target: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "promptrecon", command, str(target)],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )

    cases = ("root-dir", "nested-dir", "root-symlink", "nested-symlink", "pruned-dir")
    for case in cases:
        project = tmp_path / case
        project.mkdir()
        (project / ".promptrecon.toml").write_text("", encoding="utf-8", newline="\n")
        (project / "nested").mkdir()
        (project / "nested" / "file.txt").write_text("safe\n", encoding="utf-8", newline="\n")
        if case == "root-dir":
            (project / ".gitignore").mkdir()
        elif case == "nested-dir":
            (project / "nested" / ".promptignore").mkdir()
        elif case.endswith("symlink"):
            link = project / (".gitignore" if case == "root-symlink" else "nested/.promptignore")
            try:
                link.symlink_to(project / "nested", target_is_directory=True)
            except (OSError, NotImplementedError):
                continue
        else:
            (project / ".promptignore").write_text("pruned/\n", encoding="utf-8", newline="\n")
            (project / "pruned").mkdir()
            (project / "pruned" / ".gitignore").mkdir()

        if case == "pruned-dir":
            assert invoke(project, "scan", project).returncode == 0
            assert invoke(project, "doctor", project).returncode == 0
            assert invoke(project, "scan", project / "pruned").returncode == 0
            assert invoke(project, "doctor", project / "pruned").returncode == 0
            continue

        targets = (project, project / "nested", project / "nested" / "file.txt")
        for command in ("scan", "doctor"):
            for target in targets:
                result = invoke(project, command, target)
                assert result.returncode == 2, (case, command, target, result.stderr)


@pytest.mark.parametrize(
    "relative_output",
    [
        ".GIT/hooks/pre-commit",
        ".Git/injected.json",
        ".GITIGNORE",
        ".PROMPTIGNORE",
        "nested/missing/.GITIGNORE",
        ".PROMPTRECON.TOML",
        ".PROMPTRECON.BASELINE.JSON",
    ],
)
def test_report_output_rejects_case_variants_of_git_and_reserved_files(
    tmp_path: Path, relative_output: str,
):
    project = tmp_path / "case_project"
    project.mkdir()
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "init", "-q"],
        cwd=project, env=env, check=True, capture_output=True,
    )
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    destination = project / relative_output

    result = subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(destination)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
    )

    assert result.returncode == 2, result.stderr
    assert not destination.exists()
    assert not (project / "nested").exists()
    assert not (project / ".git" / "hooks" / "pre-commit").exists()


def test_report_output_protects_pruned_nested_files_via_differently_cased_parent_path(
    tmp_path: Path,
):
    if sys.platform != "darwin" and os.name != "nt":
        pytest.skip("case-insensitive parent-path containment applies to macOS and Windows")

    project = tmp_path / "MixedCaseProject"
    nested = project / "Nested"
    nested.mkdir(parents=True)
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "init", "-q"],
        cwd=project, env=env, check=True, capture_output=True,
    )
    (project / ".promptignore").write_text("Nested/\n", encoding="utf-8", newline="\n")
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8", newline="\n")
    nested_gitignore = nested / ".gitignore"
    nested_gitignore.write_text("keep-me.tmp\n", encoding="utf-8", newline="\n")
    nested_note = nested / "note.txt"
    nested_note.write_text("important note\n", encoding="utf-8", newline="\n")

    alt_project = tmp_path / "mixedcaseproject"
    for target_output in (
        alt_project / "nested" / ".GITIGNORE",
        alt_project / "nested" / "NOTE.TXT",
        alt_project / ".PROMPTRECON.TOML",
    ):
        result = subprocess.run(
            [sys.executable, "-m", "promptrecon", "scan", str(project), "--format", "json", "--output", str(target_output)],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == 2, (target_output, result.stderr)

    assert nested_gitignore.read_text(encoding="utf-8") == "keep-me.tmp\n"
    assert nested_note.read_text(encoding="utf-8") == "important note\n"
    assert not (project / ".promptrecon.toml").exists()
