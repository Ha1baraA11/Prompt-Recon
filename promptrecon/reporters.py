"""Independent serializers and console rendering for scan reports."""

from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import __version__
from .models import Rule, ScanResult, Severity

CSV_FIELDNAMES = (
    "severity",
    "rule_id",
    "path",
    "line",
    "confidence",
    "redacted",
    "fingerprint",
    "source",
    "commit",
)

SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def _matches_path(destination: Path, candidate: Path) -> bool:
    """Return whether two paths identify the same file, including links."""
    if destination.resolve() == candidate.resolve():
        return True
    if destination.exists() and candidate.exists():
        try:
            return os.path.samefile(destination, candidate)
        except OSError:
            return False
    return False


def _is_within_root(destination: Path, root: Path) -> bool:
    try:
        return destination.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def is_promptrecon_report(path: Path) -> bool:
    """Recognize an existing report using its format-specific signature."""
    try:
        maximum_size = 64 * 1024 * 1024
        if not path.is_file() or path.stat().st_size > maximum_size:
            return False
        with path.open("rb") as handle:
            raw = handle.read(maximum_size + 1)
        if len(raw) > maximum_size:
            return False
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False

    if text.startswith("# Prompt-Recon Scan Report\n") or text.startswith("# Prompt-Recon Scan Report\r\n"):
        return True
    first_line = text.splitlines()[0] if text else ""
    if first_line == ",".join(CSV_FIELDNAMES):
        return True
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        summary = payload.get("summary")
        if (
            {"version", "summary", "errors", "findings"}.issubset(payload)
            and isinstance(summary, dict)
            and "scanned_files" in summary
            and isinstance(payload.get("findings"), list)
        ):
            return True
        runs = payload.get("runs")
        if (
            payload.get("version") == "2.1.0"
            and isinstance(runs, list)
            and runs
            and isinstance(runs[0], dict)
            and isinstance(runs[0].get("tool"), dict)
            and isinstance(runs[0]["tool"].get("driver"), dict)
            and runs[0]["tool"]["driver"].get("name") == "Prompt-Recon"
        ):
            return True

    required = {"rule_id", "rule_name", "file", "path", "redacted", "fingerprint"}
    nonempty_lines = [line for line in text.splitlines() if line.strip()]
    if not nonempty_lines:
        return False
    try:
        for line in nonempty_lines:
            row = json.loads(line)
            if not isinstance(row, dict) or not required.issubset(row):
                return False
    except json.JSONDecodeError:
        return False
    return True


def format_json(result: ScanResult) -> str:
    """Serialize a scan as a structured JSON report."""
    payload = {
        "version": __version__,
        "summary": {
            "total": len(result.findings),
            "scanned_files": result.scanned_files,
            "suppressed_findings": result.suppressed_findings,
            "skipped_files": result.skipped_files,
            "errors": len(result.errors),
        },
        "errors": list(result.errors),
        "findings": [finding.to_record() for finding in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_jsonl(result: ScanResult) -> str:
    """Serialize one backward-compatible finding object per line."""
    return "".join(json.dumps(finding.as_dict(), sort_keys=True) + "\n" for finding in result.findings)


def format_csv(result: ScanResult) -> str:
    """Serialize canonical finding records as CSV."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDNAMES, extrasaction="raise", lineterminator="\n")
    writer.writeheader()
    writer.writerows([finding.to_record() for finding in result.findings])
    return buffer.getvalue()


def _markdown_cell(value: object) -> str:
    text = str(value)
    return text.replace("|", r"\|").replace("\r\n", "<br>").replace("\r", "<br>").replace("\n", "<br>")


def format_markdown(result: ScanResult) -> str:
    """Serialize findings as a Markdown report with safe table cells."""
    lines = [
        "# Prompt-Recon Scan Report",
        "",
        f"**Total findings:** {len(result.findings)}",
        f"**Scanned files:** {result.scanned_files}",
        f"**Suppressed findings:** {result.suppressed_findings}",
        f"**Skipped files:** {result.skipped_files}",
        f"**Errors:** {len(result.errors)}",
        "",
        "| Severity | Rule | File | Line | Value |",
        "| :--- | :--- | :--- | ---: | :--- |",
    ]
    for finding in result.findings:
        cells = (
            finding.severity.value,
            finding.rule_id,
            finding.path,
            finding.line,
            finding.redacted,
        )
        lines.append("| " + " | ".join(_markdown_cell(cell) for cell in cells) + " |")
    if result.errors:
        lines.extend(("", "## Errors", ""))
        lines.extend(f"- {_markdown_cell(error)}" for error in result.errors)
    return "\n".join(lines) + "\n"


def format_sarif(result: ScanResult, *, rules: Iterable[Rule] | None = None) -> str:
    """Serialize findings as a SARIF 2.1.0 report."""
    rules_by_id = {rule.id: rule for rule in rules or ()}
    finding_severity: dict[str, Severity] = {}
    for finding in result.findings:
        finding_severity.setdefault(finding.rule_id, finding.severity)

    descriptors = []
    for rule_id in sorted(finding_severity):
        rule = rules_by_id.get(rule_id)
        severity = rule.severity if rule is not None else finding_severity[rule_id]
        description = rule.description if rule is not None else rule_id
        descriptors.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[severity]},
                "properties": {"severity": severity.value},
            }
        )

    sarif_results = []
    for finding in result.findings:
        properties: dict[str, object] = {
            "severity": finding.severity.value,
            "confidence": finding.confidence,
            "fingerprint": finding.fingerprint,
            "source": finding.source,
        }
        if finding.commit is not None:
            properties["commit"] = finding.commit
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP[finding.severity],
                "message": {"text": f"{finding.rule_id} detected: {finding.redacted}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": finding.line},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                "properties": properties,
            }
        )

    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Prompt-Recon",
                        "version": __version__,
                        "informationUri": "https://github.com/Ha1baraA11/Prompt-Recon",
                        "rules": descriptors,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_console(result: ScanResult, *, console: Console | None = None, quiet: bool = False) -> None:
    """Render a scan result as a human-readable Rich report."""
    console = console or Console()
    if quiet:
        for finding in result.findings:
            console.print(
                f"[{finding.severity.value}] {finding.path}:{finding.line} "
                f"{finding.rule_id} {finding.redacted}",
                markup=False,
                no_wrap=True,
                soft_wrap=True,
            )
        return
    if not result.findings:
        if result.errors:
            console.print("[yellow]Scan incomplete. No findings were reported.[/yellow]")
        else:
            console.print("[green]Scan complete. No new secrets found.[/green]")
    else:
        table = Table(title="Prompt-Recon findings", show_lines=True)
        for column in ("Severity", "Rule", "File", "Line", "Value", "Source"):
            table.add_column(column)
        for finding in result.findings:
            table.add_row(
                finding.severity.value,
                finding.rule_id,
                finding.path,
                str(finding.line),
                finding.redacted,
                finding.source,
            )
        console.print(table)
    summary = (
        f"Scanned {result.scanned_files} file(s); suppressed {result.suppressed_findings}; "
        f"skipped {result.skipped_files}"
    )
    if result.errors:
        summary += f"; errors {len(result.errors)}"
    console.print(summary + ".")


def render_report(
    result: ScanResult,
    fmt: str,
    output: str | None,
    *,
    rules: Iterable[Rule] | None = None,
    quiet: bool = False,
    protected_paths: Iterable[Path] = (),
    always_protected_paths: Iterable[Path] = (),
    protected_roots: Iterable[Path] = (),
) -> None:
    """Render a report to the console or a UTF-8 output file."""
    for error in result.errors:
        print(f"Prompt-Recon error: {error}", file=sys.stderr)
    if fmt == "console":
        render_console(result, quiet=quiet)
        return
    if output is None:
        raise ValueError(f"--output is required for {fmt}")

    serializers = {
        "json": format_json,
        "jsonl": format_jsonl,
        "csv": format_csv,
        "markdown": format_markdown,
        "sarif": lambda scan_result: format_sarif(scan_result, rules=rules),
    }
    try:
        serializer = serializers[fmt]
    except KeyError as exc:
        raise ValueError(f"unsupported report format: {fmt}") from exc
    report = serializer(result)
    if output == "-":
        sys.stdout.write(report)
    else:
        destination = Path(output)
        protected_paths = tuple(protected_paths)
        always_protected_paths = tuple(always_protected_paths)
        protected_roots = tuple(protected_roots)
        if destination.exists() and destination.is_dir():
            raise ValueError(f"report output path is a directory: {destination}")
        if ".git" in destination.resolve().parts or ".git" in destination.parts:
            raise ValueError(f"refusing to write report inside a .git directory: {destination}")
        if any(_matches_path(destination, candidate) for candidate in always_protected_paths):
            raise ValueError(f"refusing to overwrite protected input/state file: {destination}")

        matches_protected_path = any(_matches_path(destination, candidate) for candidate in protected_paths)
        within_protected_root = destination.exists() and any(
            _is_within_root(destination, root) for root in protected_roots
        )
        if matches_protected_path or within_protected_root:
            # A report reached through an alias is still an input file. Only
            # the report's own pathname can be safely atomically replaced.
            alias_of_protected_path = any(
                _matches_path(destination, candidate)
                and (
                    destination.is_symlink()
                    or (destination.parent.resolve() / destination.name) != candidate.resolve()
                )
                for candidate in protected_paths
            )
            if alias_of_protected_path or not is_promptrecon_report(destination):
                raise ValueError(f"refusing to overwrite protected input/state file: {destination}")

        destination.parent.mkdir(parents=True, exist_ok=True)
        existing_mode = destination.stat().st_mode if destination.exists() else None
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("wb", dir=destination.parent, delete=False) as handle:
                temporary_path = Path(handle.name)
                handle.write(report.encode("utf-8"))
            if existing_mode is not None:
                os.chmod(temporary_path, existing_mode)
            os.replace(temporary_path, destination)
        except BaseException:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
