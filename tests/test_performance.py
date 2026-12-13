from __future__ import annotations

from pathlib import Path

import pathspec
import pytest

from promptrecon.core import scan_worktree
from promptrecon.models import Rule, ScanOptions, Severity
from promptrecon.reporters import render_report


def test_thousand_file_scan_deduplicates_paths_and_skips_candidate_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    files = [project / f"file-{index:04d}.txt" for index in range(1000)]
    for path in files:
        path.write_text("ordinary content\n", encoding="utf-8", newline="\n")

    result = scan_worktree(
        ScanOptions(project, project_root=project),
        (),
        pathspec.GitIgnoreSpec.from_lines([]),
    )
    assert result.scanned_files == 1000
    assert len(result.scanned_paths) == 1000
    assert len(set(result.scanned_paths)) == 1000

    original_stat = Path.stat
    statted: list[Path] = []

    def record_stat(path: Path, *args: object, **kwargs: object):
        statted.append(path)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", record_stat)
    destination = tmp_path / "reports" / "scan.json"
    render_report(
        result,
        "json",
        str(destination),
        protected_paths=tuple(files),
        protected_roots=(project,),
    )
    assert destination.is_file()
    assert not set(files).intersection(statted)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_high_density_matches_are_ordered_deduplicated_and_redacted(
    tmp_path: Path, newline: str,
) -> None:
    prefix = "SYNTHETIC_"
    rule = Rule(
        id="synthetic_dense",
        description="Synthetic high-density regression rule",
        pattern=r"credential=(SYNTHETIC_[A-Z0-9]+)",
        severity=Severity.HIGH,
        secret_group=1,
    )
    values = [prefix + f"{index:04d}" for index in range(250)]
    content = newline.join(f"credential={value}" for value in values) + newline
    source = tmp_path / "dense.txt"
    source.write_text(content, encoding="utf-8", newline="")

    result = scan_worktree(
        ScanOptions(source, project_root=tmp_path),
        (rule,),
        pathspec.GitIgnoreSpec.from_lines([]),
    )
    assert len(result.findings) == 250
    assert [finding.line for finding in result.findings] == list(range(1, 251))
    assert [finding.fingerprint for finding in result.findings] == list(
        dict.fromkeys(finding.fingerprint for finding in result.findings)
    )
    assert all(value not in finding.redacted for value, finding in zip(values, result.findings, strict=True))
    report = tmp_path / "dense.json"
    render_report(result, "json", str(report))
    report_text = report.read_text(encoding="utf-8")
    assert all(value not in report_text for value in values)
    assert report_text.count("[REDACTED ") == 250
