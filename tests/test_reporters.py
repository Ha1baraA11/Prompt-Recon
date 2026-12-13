from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from promptrecon import __version__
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
