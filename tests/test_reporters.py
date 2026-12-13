from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from promptrecon import __version__
from promptrecon import reporters as reporters_module
from promptrecon.core import redact
from promptrecon.models import Finding, Rule, ScanResult, Severity
from promptrecon.reporters import (
    CSV_FIELDNAMES,
    SARIF_LEVEL_MAP,
    format_csv,
    format_json,
    format_jsonl,
    format_markdown,
    format_sarif,
    is_promptrecon_report,
    render_console,
    render_report,
)


def _finding(
    severity: Severity = Severity.HIGH,
    *,
    rule_id: str = "demo_rule",
    path: str = "sample.py",
    line: int = 4,
    redacted: str = "[REDACTED]",
    fingerprint: str = "fingerprint-a",
    source: str = "worktree",
    commit: str | None = None,
) -> Finding:
    return Finding(rule_id, path, line, severity, 0.75, redacted, fingerprint, source, commit)


def _csv_rows(text: str) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    return reader.fieldnames or [], list(reader)


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "promptrecon", "scan", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _configured_scan_target(tmp_path: Path) -> tuple[Path, str]:
    sample = "CANARY-" + "12345678"
    config = tmp_path / ".promptrecon.toml"
    config.write_text(
        '[[rule]]\n'
        'id = "canary_rule"\n'
        'description = "test canary"\n'
        'pattern = "CANARY-[0-9]{8}"\n'
        'severity = "high"\n',
        encoding="utf-8",
    )
    (tmp_path / "sample.py").write_text(f"value = {sample}\n", encoding="utf-8")
    return tmp_path, sample


def test_finding_keeps_legacy_dict_and_has_canonical_record():
    finding = _finding()

    assert finding.as_dict()["file"] == finding.path
    assert finding.as_dict()["rule_name"] == finding.rule_id
    record = finding.to_record()
    assert list(record) == list(CSV_FIELDNAMES)
    assert record == {
        "severity": "high",
        "rule_id": "demo_rule",
        "path": "sample.py",
        "line": 4,
        "confidence": 0.75,
        "redacted": "[REDACTED]",
        "fingerprint": "fingerprint-a",
        "source": "worktree",
        "commit": None,
    }


@pytest.mark.parametrize(
    "fmt,valid_text,invalid_text",
    [
        ("json", format_json(ScanResult()), "{}"),
        ("sarif", format_sarif(ScanResult()), '{"version":"2.1.0","runs":[]}'),
        ("markdown", format_markdown(ScanResult()), "# Prompt-Recon Scan Report\n"),
        ("csv", format_csv(ScanResult()), "wrong,header\n"),
        ("jsonl", "", '{"rule_id":"bad"}\n'),
    ],
)
def test_is_promptrecon_report_validates_each_report_format(
    tmp_path: Path, fmt: str, valid_text: str, invalid_text: str
):
    suffix = {"json": ".json", "sarif": ".sarif", "markdown": ".md", "csv": ".csv", "jsonl": ".jsonl"}[fmt]
    valid_path = tmp_path / f"valid{suffix}"
    valid_path.write_text(valid_text, encoding="utf-8", newline="\n")
    assert is_promptrecon_report(valid_path, expected_format=fmt)
    if fmt == "jsonl":
        assert not is_promptrecon_report(valid_path)

    invalid_path = tmp_path / f"invalid{suffix}"
    invalid_path.write_text(invalid_text, encoding="utf-8", newline="\n")
    assert not is_promptrecon_report(invalid_path, expected_format=fmt)
    assert not is_promptrecon_report(invalid_path)


def test_is_promptrecon_report_rejects_bad_shapes_and_handles_markdown_errors(tmp_path: Path):
    errors_path = tmp_path / "errors.md"
    errors_path.write_text(format_markdown(ScanResult(errors=["failed"])), encoding="utf-8", newline="\n")
    assert is_promptrecon_report(errors_path, expected_format="markdown")

    malformed_markdown = tmp_path / "malformed.md"
    malformed_markdown.write_text(
        format_markdown(ScanResult(errors=["failed"])).replace("- failed", "failed"),
        encoding="utf-8",
        newline="\n",
    )
    assert not is_promptrecon_report(malformed_markdown, expected_format="markdown")

    malformed_json = tmp_path / "malformed.json"
    malformed_json.write_text("{", encoding="utf-8")
    assert not is_promptrecon_report(malformed_json, expected_format="json")
    assert not is_promptrecon_report(malformed_json)
    assert not is_promptrecon_report(errors_path, expected_format="unknown")


def test_is_promptrecon_report_rejects_oversized_unreadable_and_symlink_files(tmp_path: Path, monkeypatch):
    oversized = tmp_path / "large.json"
    with oversized.open("wb") as handle:
        handle.truncate(64 * 1024 * 1024 + 1)
    assert not is_promptrecon_report(oversized, expected_format="json")

    target = tmp_path / "target.json"
    target.write_text(format_json(ScanResult()), encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError):
        pass
    else:
        assert not is_promptrecon_report(link, expected_format="json")

    original_open = Path.open

    def failing_open(path: Path, *args, **kwargs):
        if path == target:
            raise OSError("unreadable")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failing_open)
    assert not is_promptrecon_report(target, expected_format="json")


def test_is_promptrecon_report_empty_jsonl_requires_single_link_and_matching_suffix(tmp_path: Path):
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert is_promptrecon_report(empty, expected_format="jsonl")
    assert not is_promptrecon_report(empty)

    other_suffix = tmp_path / "empty.txt"
    other_suffix.write_text("", encoding="utf-8")
    assert not is_promptrecon_report(other_suffix, expected_format="jsonl")

    hardlink = tmp_path / "linked.jsonl"
    try:
        os.link(empty, hardlink)
    except OSError:
        return
    assert not is_promptrecon_report(empty, expected_format="jsonl")


def test_is_promptrecon_report_accepts_structural_finding_records(tmp_path: Path):
    finding = _finding(redacted="[REDACTED value]", fingerprint="a" * 64)
    result = ScanResult(findings=[finding])
    reports = {
        "json": ("report.json", format_json(result)),
        "csv": ("report.csv", format_csv(result)),
        "jsonl": ("report.jsonl", format_jsonl(result)),
    }
    for fmt, (filename, content) in reports.items():
        path = tmp_path / filename
        path.write_text(content, encoding="utf-8", newline="\n")
        assert is_promptrecon_report(path, expected_format=fmt)
        assert is_promptrecon_report(path)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda payload: payload.update(version=""),
        lambda payload: payload.update(errors=[1]),
        lambda payload: payload["summary"].update(total=True),
        lambda payload: payload["summary"].update(extra=0),
        lambda payload: payload.update(findings={}),
        lambda payload: payload["findings"].append({"severity": "high"}),
    ],
)
def test_is_promptrecon_report_rejects_invalid_json_shapes(tmp_path: Path, mutation):
    payload = json.loads(format_json(ScanResult()))
    mutation(payload)
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
    assert not is_promptrecon_report(path, expected_format="json")


def test_csv_export_uses_canonical_columns_and_redacts_raw_value():
    raw_value = "CANARY-" + "12345678"
    result = ScanResult(findings=[_finding(redacted=redact(raw_value))])

    report = format_csv(result)
    fields, rows = _csv_rows(report)

    assert fields == list(CSV_FIELDNAMES)
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "demo_rule"
    assert rows[0]["commit"] == ""
    assert raw_value not in report


@pytest.mark.parametrize("legacy", [False, True], ids=["format-option", "legacy-flag"])
def test_cli_csv_export_with_findings(tmp_path: Path, legacy: bool):
    target, raw_value = _configured_scan_target(tmp_path)
    report_path = tmp_path / "report.csv"
    if legacy:
        command = _cli(str(target), "--csv", str(report_path))
    else:
        command = _cli(str(target), "--format", "csv", "--output", str(report_path))

    fields, rows = _csv_rows(report_path.read_text(encoding="utf-8"))

    assert command.returncode == 1
    assert fields == list(CSV_FIELDNAMES)
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "canary_rule"
    assert raw_value not in report_path.read_text(encoding="utf-8")


def test_sarif_21_maps_all_severities_and_includes_rules_and_locations():
    severities = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    findings = [
        _finding(
            severity,
            rule_id=f"rule_{severity.value}",
            path=f"{severity.value}.py",
            line=index + 1,
            redacted=redact("CANARY-" + severity.value),
            fingerprint=f"fingerprint-{index}",
            commit="abc123" if index == 0 else None,
        )
        for index, severity in enumerate(severities)
    ]
    rules = [
        Rule(finding.rule_id, f"Description for {finding.rule_id}", "unused", finding.severity)
        for finding in findings
    ]
    result = ScanResult(findings=findings)

    report = format_sarif(result, rules=rules)
    payload = json.loads(report)
    run = payload["runs"][0]
    driver = run["tool"]["driver"]

    assert payload["version"] == "2.1.0"
    assert payload["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert driver["version"] == __version__
    assert [descriptor["id"] for descriptor in driver["rules"]] == sorted(rule.id for rule in rules)
    descriptors = {descriptor["id"]: descriptor for descriptor in driver["rules"]}
    for rule in rules:
        descriptor = descriptors[rule.id]
        assert descriptor["name"] == rule.id
        assert descriptor["shortDescription"] == {"text": rule.description}
        assert descriptor["defaultConfiguration"]["level"] == SARIF_LEVEL_MAP[rule.severity]
        assert descriptor["properties"]["severity"] == rule.severity.value

    assert [item["level"] for item in run["results"]] == ["note", "warning", "error", "error"]
    for finding, item in zip(findings, run["results"], strict=True):
        assert item["properties"]["severity"] == finding.severity.value
        assert item["partialFingerprints"] == {"primaryLocationLineHash": finding.fingerprint}
        assert item["locations"] == [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {"startLine": finding.line},
                }
            }
        ]
        assert item["message"]["text"].startswith(f"{finding.rule_id} detected: [REDACTED")
    assert run["results"][0]["properties"]["commit"] == "abc123"
    assert "CANARY-" not in report


def test_sarif_rule_descriptor_falls_back_to_finding_data():
    result = ScanResult(findings=[_finding(Severity.LOW, rule_id="unmapped_rule")])

    descriptor = json.loads(format_sarif(result))["runs"][0]["tool"]["driver"]["rules"][0]

    assert descriptor["id"] == "unmapped_rule"
    assert descriptor["shortDescription"] == {"text": "unmapped_rule"}
    assert descriptor["defaultConfiguration"]["level"] == "note"
    assert descriptor["properties"]["severity"] == "low"


def test_json_is_structured_and_uses_canonical_findings():
    result = ScanResult(
        findings=[_finding()],
        scanned_files=3,
        suppressed_findings=2,
        skipped_files=1,
        errors=["cannot read file"],
    )

    payload = json.loads(format_json(result))

    assert payload["version"] == __version__
    assert payload["summary"] == {
        "total": 1,
        "scanned_files": 3,
        "suppressed_findings": 2,
        "skipped_files": 1,
        "errors": 1,
    }
    assert payload["errors"] == ["cannot read file"]
    assert list(payload["findings"][0]) == list(CSV_FIELDNAMES)
    assert "file" not in payload["findings"][0]
    assert "rule_name" not in payload["findings"][0]


def test_jsonl_preserves_legacy_finding_dictionary():
    finding = _finding()

    lines = format_jsonl(ScanResult(findings=[finding])).splitlines()

    assert len(lines) == 1
    assert json.loads(lines[0]) == finding.as_dict()
    assert '"file"' in lines[0]
    assert '"rule_name"' in lines[0]


def test_markdown_escapes_pipes_and_newlines():
    result = ScanResult(
        findings=[_finding(path="dir|name/file.py", redacted="safe | evidence\ncontinued")],
        scanned_files=5,
    )

    report = format_markdown(result)

    assert "**Total findings:** 1" in report
    assert "**Scanned files:** 5" in report
    assert r"dir\|name/file.py" in report
    assert r"safe \| evidence<br>continued" in report


def test_console_renders_clean_findings_and_incomplete_states():
    clean_output = io.StringIO()
    render_console(ScanResult(scanned_files=2), console=Console(file=clean_output, color_system=None, width=120))
    assert "Scan complete. No new secrets found." in clean_output.getvalue()
    assert "Scanned 2 file(s)" in clean_output.getvalue()

    findings_output = io.StringIO()
    render_console(
        ScanResult(findings=[_finding()], scanned_files=1),
        console=Console(file=findings_output, color_system=None, width=120),
    )
    assert "Prompt-Recon findings" in findings_output.getvalue()
    assert "demo_rule" in findings_output.getvalue()
    assert "[REDACTED]" in findings_output.getvalue()

    incomplete_output = io.StringIO()
    render_console(
        ScanResult(errors=["cannot read sample.py"]),
        console=Console(file=incomplete_output, color_system=None, width=120),
    )
    assert "Scan incomplete" in incomplete_output.getvalue()
    assert "errors 1" in incomplete_output.getvalue()


def test_render_report_writes_errors_to_stderr(capsys: pytest.CaptureFixture[str]):
    render_report(ScanResult(errors=["cannot read sample.py"]), "console", None)

    assert "Prompt-Recon error: cannot read sample.py" in capsys.readouterr().err


def test_cli_json_stdout_and_missing_output(tmp_path: Path):
    target, raw_value = _configured_scan_target(tmp_path)

    stdout_report = _cli(str(target), "--format", "json", "--output", "-")
    payload = json.loads(stdout_report.stdout)
    missing_output = _cli(str(target), "--format", "json")

    assert stdout_report.returncode == 1
    assert payload["summary"]["total"] == 1
    assert payload["findings"][0]["rule_id"] == "canary_rule"
    assert raw_value not in stdout_report.stdout
    assert missing_output.returncode == 2
    assert "--output is required for json" in missing_output.stderr


def test_cli_refuses_to_overwrite_single_file_scan_target(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    source = target / "sample.py"
    secret = target / "secret.py"
    source.rename(secret)
    before = secret.read_bytes()

    result = _cli(str(secret), "--format", "jsonl", "--output", str(secret))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert secret.read_bytes() == before


def test_cli_refuses_symlink_report_alias_of_scan_target(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    source = target / "sample.py"
    alias = target / "alias.jsonl"
    try:
        alias.symlink_to(source)
    except OSError as exc:
        pytest.skip(f"symlinks are unavailable: {exc}")
    before = source.read_bytes()

    result = _cli(str(source), "--format", "jsonl", "--output", str(alias))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert source.read_bytes() == before
    assert alias.is_symlink()


def test_cli_refuses_hardlink_report_alias_of_scan_target(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    source = target / "sample.py"
    alias = target / "alias.jsonl"
    try:
        os.link(source, alias)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"hardlinks are unavailable: {exc}")
    before = source.read_bytes()

    result = _cli(str(source), "--format", "jsonl", "--output", str(alias))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert source.read_bytes() == before


def test_cli_protects_config_and_baseline_outputs(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    config = target / ".promptrecon.toml"
    config_before = config.read_bytes()
    config_result = _cli(str(target), "--format", "json", "--output", str(config))

    baseline = target / "custom-baseline.json"
    baseline.write_text('{"version": 1, "entries": []}\n', encoding="utf-8")
    baseline_before = baseline.read_bytes()
    baseline_result = _cli(
        str(target), "--format", "json", "--baseline", str(baseline), "--output", str(baseline)
    )

    assert config_result.returncode == 2
    assert config.read_bytes() == config_before
    assert baseline_result.returncode == 2
    assert baseline.read_bytes() == baseline_before


def test_cli_protects_git_metadata_and_finding_sources_inside_scan_directory(tmp_path: Path):
    target, raw_value = _configured_scan_target(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    git_config = target / ".git" / "config"
    git_config_before = git_config.read_bytes()
    git_result = _cli(str(target), "--format", "json", "--output", str(git_config))

    second_source = target / "second.py"
    second_source.write_text(f'value = "{raw_value}"\n', encoding="utf-8")
    second_before = second_source.read_bytes()
    finding_result = _cli(str(target), "--format", "jsonl", "--output", str(second_source))

    assert git_result.returncode == 2
    assert git_config.read_bytes() == git_config_before
    assert finding_result.returncode == 2
    assert second_source.read_bytes() == second_before


@pytest.mark.parametrize("filename", ["clean.py", "__init__.py", ".env", "notes.txt"])
def test_cli_refuses_existing_non_report_files_inside_scanned_directory(tmp_path: Path, filename: str):
    target, _ = _configured_scan_target(tmp_path)
    source = target / filename
    source.write_text("ordinary user data\n", encoding="utf-8")
    before = source.read_bytes()

    result = _cli(str(target), "--format", "jsonl", "--output", str(source))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert source.read_bytes() == before


def test_cli_refuses_baseline_suppressed_source_output(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    report = _cli(str(target), "--format", "json", "--output", "-")
    fingerprint = json.loads(report.stdout)["findings"][0]["fingerprint"]
    baseline = target / "baseline.json"
    baseline.write_text(json.dumps({"version": 2, "entries": [fingerprint]}) + "\n", encoding="utf-8")
    source = target / "sample.py"
    before = source.read_bytes()

    result = _cli(
        str(target), "--format", "jsonl", "--baseline", str(baseline), "--output", str(source)
    )

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert source.read_bytes() == before


@pytest.mark.parametrize("link_type", ["symlink", "hardlink"])
def test_cli_refuses_directory_report_alias_of_clean_source(tmp_path: Path, link_type: str):
    target, _ = _configured_scan_target(tmp_path)
    source = target / "clean.py"
    source.write_text("value = 'not a secret'\n", encoding="utf-8")
    alias = target / "alias.jsonl"
    try:
        if link_type == "symlink":
            alias.symlink_to(source)
        else:
            os.link(source, alias)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"{link_type}s are unavailable: {exc}")
    before = source.read_bytes()

    result = _cli(str(target), "--format", "jsonl", "--output", str(alias))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert source.read_bytes() == before


def test_cli_updates_existing_report_inside_scanned_directory(tmp_path: Path):
    target, raw_value = _configured_scan_target(tmp_path)
    report_path = target / "results.sarif"
    first = _cli(str(target), "--format", "sarif", "--output", str(report_path))
    first_payload = json.loads(report_path.read_text(encoding="utf-8"))
    second_source = target / "second.py"
    second_source.write_text(f'value = "{raw_value}"\n', encoding="utf-8")
    second = _cli(str(target), "--format", "sarif", "--output", str(report_path))
    second_payload = json.loads(report_path.read_text(encoding="utf-8"))

    assert first.returncode == 1
    assert first_payload["runs"][0]["results"]
    assert second.returncode == 1
    assert len(second_payload["runs"][0]["results"]) == 2


def test_cli_zero_hit_jsonl_report_lifecycle(tmp_path: Path):
    target, raw_value = _configured_scan_target(tmp_path)
    source = target / "sample.py"
    source.unlink()
    report_path = target / "results.jsonl"

    codes = [_cli(str(target), "--format", "jsonl", "--output", str(report_path)).returncode for _ in range(2)]
    source.write_text(f'value = "{raw_value}"\n', encoding="utf-8", newline="\n")
    codes.append(_cli(str(target), "--format", "jsonl", "--output", str(report_path)).returncode)
    source.unlink()
    codes.extend(_cli(str(target), "--format", "jsonl", "--output", str(report_path)).returncode for _ in range(2))

    assert codes == [0, 0, 1, 0, 0]
    assert report_path.read_bytes() == b""


@pytest.mark.parametrize("filename", ["__init__.py", "empty.py", "empty.txt", "empty.json"])
def test_cli_refuses_empty_non_jsonl_files_as_jsonl_output(tmp_path: Path, filename: str):
    target, _ = _configured_scan_target(tmp_path)
    output = target / filename
    output.write_bytes(b"")

    result = _cli(str(target), "--format", "jsonl", "--output", str(output))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert output.read_bytes() == b""


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_cli_refuses_handwritten_promptrecon_markdown_note(tmp_path: Path, fmt: str):
    target, _ = _configured_scan_target(tmp_path)
    note = target / "notes.md"
    note.write_text("# Prompt-Recon Scan Report\nmy notes here\n", encoding="utf-8", newline="\n")
    before = note.read_bytes()

    result = _cli(str(target), "--format", fmt, "--output", str(note))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert note.read_bytes() == before


@pytest.mark.parametrize(
    ("existing_format", "suffix", "finding"),
    [("markdown", ".md", True), ("csv", ".csv", True), ("jsonl", ".jsonl", False), ("jsonl", ".jsonl", True)],
)
def test_cli_json_refuses_other_format_report_inside_project(
    tmp_path: Path, existing_format: str, suffix: str, finding: bool
):
    target, raw_value = _configured_scan_target(tmp_path)
    if not finding:
        (target / "sample.py").unlink()
    report_path = target / f"report{suffix}"
    original_result = _cli(str(target), "--format", existing_format, "--output", str(report_path))
    assert original_result.returncode == (1 if finding else 0)
    before = report_path.read_bytes()

    result = _cli(str(target), "--format", "json", "--output", str(report_path))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert report_path.read_bytes() == before


def test_cli_refuses_arbitrary_existing_file_inside_scanned_directory(tmp_path: Path):
    target, _ = _configured_scan_target(tmp_path)
    report_path = target / "results.sarif"
    report_path.write_text("previous report", encoding="utf-8")
    before = report_path.read_bytes()

    result = _cli(str(target), "--format", "sarif", "--output", str(report_path))

    assert result.returncode == 2
    assert "refusing to overwrite protected input/state file" in result.stderr
    assert report_path.read_bytes() == before


def test_report_output_directory_is_rejected(tmp_path: Path):
    destination = tmp_path / "directory"
    destination.mkdir()

    with pytest.raises(ValueError, match="report output path is a directory"):
        render_report(ScanResult(), "json", str(destination))


def test_atomic_report_write_preserves_mode_and_cleans_temp_after_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    destination = tmp_path / "report.json"
    destination.write_text("old report", encoding="utf-8")
    destination.chmod(0o640)
    previous = destination.read_bytes()

    def fail_replace(_source: object, _destination: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(reporters_module.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        render_report(ScanResult(), "json", str(destination))

    assert destination.read_bytes() == previous
    assert list(tmp_path.glob("tmp*")) == []

    monkeypatch.undo()
    render_report(ScanResult(), "json", str(destination))
    if os.name != "nt":
        assert destination.stat().st_mode & 0o777 == 0o640
