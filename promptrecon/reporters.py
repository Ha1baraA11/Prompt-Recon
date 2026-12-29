"""Independent serializers and console rendering for scan reports."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

from rich.console import Console
from rich.table import Table
from rich.text import Text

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


def _is_hex_sha256(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _is_valid_severity(value: object) -> bool:
    return value in {"low", "medium", "high", "critical"}


def _is_redacted(value: object) -> bool:
    return isinstance(value, str) and value.startswith("[REDACTED ") and value.endswith("]")


def _valid_json_report(payload: object) -> bool:
    if not isinstance(payload, dict) or set(payload) != {"version", "summary", "errors", "findings"}:
        return False
    summary = payload["summary"]
    if not isinstance(payload["version"], str) or not payload["version"]:
        return False
    if not isinstance(payload["errors"], list) or not all(isinstance(error, str) for error in payload["errors"]):
        return False
    summary_keys = {"total", "scanned_files", "suppressed_findings", "skipped_files", "errors"}
    if not isinstance(summary, dict) or set(summary) != summary_keys:
        return False
    if not all(isinstance(value, int) and not isinstance(value, bool) for value in summary.values()):
        return False
    findings = payload["findings"]
    if not isinstance(findings, list):
        return False
    return all(
        isinstance(item, dict)
        and set(item) == set(CSV_FIELDNAMES)
        and _is_valid_severity(item["severity"])
        and isinstance(item["line"], int)
        and not isinstance(item["line"], bool)
        and _is_hex_sha256(item["fingerprint"])
        and _is_redacted(item["redacted"])
        for item in findings
    )


def _valid_sarif_report(payload: object) -> bool:
    if not isinstance(payload, dict) or payload.get("version") != "2.1.0":
        return False
    if payload.get("$schema") != "https://json.schemastore.org/sarif-2.1.0.json":
        return False
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs or not isinstance(runs[0], dict):
        return False
    tool = runs[0].get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    return (
        isinstance(driver, dict)
        and driver.get("name") == "Prompt-Recon"
        and driver.get("informationUri") == "https://github.com/Ha1baraA11/Prompt-Recon"
        and isinstance(runs[0].get("results"), list)
    )


def _valid_markdown_report(text: str) -> bool:
    lines = text.splitlines()
    summary_patterns = (
        r"^\*\*Total findings:\*\* \d+$",
        r"^\*\*Scanned files:\*\* \d+$",
        r"^\*\*Suppressed findings:\*\* \d+$",
        r"^\*\*Skipped files:\*\* \d+$",
        r"^\*\*Errors:\*\* \d+$",
    )
    if len(lines) < 10 or lines[0] != "# Prompt-Recon Scan Report" or lines[1] != "":
        return False
    if not all(re.fullmatch(pattern, lines[index]) for index, pattern in enumerate(summary_patterns, start=2)):
        return False
    if lines[7] != "" or lines[8] != "| Severity | Rule | File | Line | Value |":
        return False
    if lines[9] != "| :--- | :--- | :--- | ---: | :--- |":
        return False
    index = 10
    while index < len(lines) and lines[index].startswith("| ") and lines[index].endswith(" |"):
        severity = lines[index][2:].split(" | ", 1)[0]
        if not _is_valid_severity(severity) or "[REDACTED " not in lines[index]:
            return False
        index += 1
    if index == len(lines):
        return True
    if lines[index:index + 3] != ["", "## Errors", ""] or index + 3 >= len(lines):
        return False
    return all(line.startswith("- ") for line in lines[index + 3:])


def _valid_csv_report(text: str) -> bool:
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error:
        return False
    return bool(rows) and rows[0] == list(CSV_FIELDNAMES) and all(
        len(row) == len(CSV_FIELDNAMES)
        and _is_valid_severity(row[0])
        and row[3].isdigit()
        and _is_redacted(row[5])
        and _is_hex_sha256(row[6])
        for row in rows[1:]
    )


def _valid_jsonl_report(text: str) -> bool:
    required = {"rule_id", "path", "line", "severity", "confidence", "redacted", "fingerprint", "source", "commit", "file", "rule_name"}
    nonempty_lines = [line for line in text.splitlines() if line.strip()]
    if not nonempty_lines:
        return False
    try:
        for line in nonempty_lines:
            row = json.loads(line)
            if (
                not isinstance(row, dict)
                or set(row) != required
                or not _is_valid_severity(row["severity"])
                or not isinstance(row["line"], int)
                or isinstance(row["line"], bool)
                or not _is_redacted(row["redacted"])
                or not _is_hex_sha256(row["fingerprint"])
            ):
                return False
    except (json.JSONDecodeError, TypeError):
        return False
    return True


def is_promptrecon_report(path: Path, *, expected_format: str | None = None) -> bool:
    """Recognize a structurally valid Prompt-Recon report."""
    try:
        maximum_size = 64 * 1024 * 1024
        if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum_size:
            return False
        with path.open("rb") as handle:
            raw = handle.read(maximum_size + 1)
        if len(raw) > maximum_size:
            return False
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False

    if not raw:
        if expected_format != "jsonl" or path.suffix.lower() not in {".jsonl", ".ndjson"}:
            return False
        try:
            return path.stat().st_nlink == 1
        except OSError:
            return False

    validators = {
        "json": lambda: _valid_json_report(json.loads(text)),
        "jsonl": lambda: _valid_jsonl_report(text),
        "csv": lambda: _valid_csv_report(text),
        "markdown": lambda: _valid_markdown_report(text),
        "sarif": lambda: _valid_sarif_report(json.loads(text)),
    }
    if expected_format is not None:
        validator = validators.get(expected_format)
        if validator is None:
            return False
        try:
            return validator()
        except (json.JSONDecodeError, TypeError):
            return False
    for validator in validators.values():
        try:
            if validator():
                return True
        except (json.JSONDecodeError, TypeError):
            continue
    return False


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
                            "artifactLocation": {"uri": quote(finding.path, safe="/-._~")},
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
                Text(finding.severity.value),
                Text(finding.rule_id),
                Text(finding.path),
                Text(str(finding.line)),
                Text(finding.redacted),
                Text(finding.source),
            )
        console.print(table)
    summary = (
        f"Scanned {result.scanned_files} file(s); suppressed {result.suppressed_findings}; "
        f"skipped {result.skipped_files}"
    )
    if result.errors:
        summary += f"; errors {len(result.errors)}"
    console.print(summary + ".")


def _path_parts(path: Path, *, case_insensitive: bool) -> tuple[str, ...]:
    return tuple(part.casefold() for part in path.parts) if case_insensitive else path.parts


def _path_equals(left: Path, right: Path, *, case_insensitive: bool) -> bool:
    return _path_parts(left, case_insensitive=case_insensitive) == _path_parts(
        right, case_insensitive=case_insensitive
    )


def _path_is_relative_to(path: Path, root: Path, *, case_insensitive: bool) -> bool:
    if not case_insensitive:
        return path.is_relative_to(root)
    path_parts = _path_parts(path, case_insensitive=True)
    root_parts = _path_parts(root, case_insensitive=True)
    return len(path_parts) >= len(root_parts) and path_parts[: len(root_parts)] == root_parts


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
        destination_exists = False
        destination_stat: os.stat_result | None = None
        try:
            destination_stat = destination.lstat()
            destination_exists = True
        except OSError:
            pass
        if destination_exists and destination_stat is not None:
            if stat.S_ISLNK(destination_stat.st_mode):
                raise ValueError(f"refusing to overwrite protected input/state file: {destination}")
            if stat.S_ISDIR(destination_stat.st_mode):
                raise ValueError(f"report output path is a directory: {destination}")
            if not stat.S_ISREG(destination_stat.st_mode) or destination_stat.st_nlink > 1:
                raise ValueError(f"refusing to overwrite protected input/state file: {destination}")
        destination_resolved = destination.resolve()
        destination_parent_name = destination.parent.resolve() / destination.name
        if any(part.casefold() == ".git" for part in (*destination_resolved.parts, *destination.parts)):
            raise ValueError(f"refusing to write report inside a .git directory: {destination}")

        case_insensitive_fs = sys.platform == "darwin" or os.name == "nt"
        resolved_protected_roots = tuple(root.resolve() for root in protected_roots)
        reserved_ignore_names = {".gitignore", ".promptignore"}
        if (
            destination_resolved.name.casefold() in reserved_ignore_names
            or destination.name.casefold() in reserved_ignore_names
        ) and any(
            _path_is_relative_to(destination_resolved, root, case_insensitive=case_insensitive_fs)
            or _path_is_relative_to(destination_parent_name, root, case_insensitive=case_insensitive_fs)
            for root in resolved_protected_roots
        ):
            raise ValueError(f"refusing to overwrite protected input/state file: {destination}")
        reserved_root_names = {".promptrecon.toml", ".promptrecon.baseline.json"}
        if (
            destination_resolved.name.casefold() in reserved_root_names
            or destination.name.casefold() in reserved_root_names
        ) and any(
            _path_equals(destination_resolved.parent, root, case_insensitive=case_insensitive_fs)
            or _path_equals(destination_parent_name.parent, root, case_insensitive=case_insensitive_fs)
            for root in resolved_protected_roots
        ):
            raise ValueError(f"refusing to overwrite protected input/state file: {destination}")

        candidate_cache: dict[Path, tuple[Path, os.stat_result | None]] = {}
        parent_cache: dict[Path, Path] = {}
        for candidate in always_protected_paths:
            if candidate in candidate_cache:
                continue
            candidate_resolved = candidate.resolve()
            candidate_stat: os.stat_result | None = None
            if destination_exists:
                try:
                    candidate_stat = candidate.stat()
                except OSError:
                    pass
            candidate_cache[candidate] = (candidate_resolved, candidate_stat)

        for candidate in protected_paths:
            if candidate in candidate_cache:
                continue
            if destination_exists:
                candidate_resolved = candidate.resolve()
                try:
                    candidate_stat = candidate.stat()
                except OSError:
                    candidate_stat = None
            else:
                parent = candidate.parent
                resolved_parent = parent_cache.get(parent)
                if resolved_parent is None:
                    resolved_parent = parent.resolve()
                    parent_cache[parent] = resolved_parent
                candidate_resolved = resolved_parent / candidate.name
                candidate_stat = None
            candidate_cache[candidate] = (candidate_resolved, candidate_stat)

        def matches_protected(candidate: Path) -> bool:
            candidate_resolved, candidate_stat = candidate_cache[candidate]
            if _path_equals(destination_resolved, candidate_resolved, case_insensitive=case_insensitive_fs):
                return True
            if case_insensitive_fs and _path_equals(
                destination_parent_name, candidate_resolved, case_insensitive=True
            ):
                return True
            return (
                destination_stat is not None
                and candidate_stat is not None
                and os.path.samestat(destination_stat, candidate_stat)
            )

        if any(matches_protected(candidate) for candidate in always_protected_paths):
            raise ValueError(f"refusing to overwrite protected input/state file: {destination}")

        matches_protected_path = any(matches_protected(candidate) for candidate in protected_paths)
        within_protected_root = destination_exists and any(
            _path_is_relative_to(destination_resolved, root, case_insensitive=case_insensitive_fs)
            or _path_is_relative_to(destination_parent_name, root, case_insensitive=case_insensitive_fs)
            for root in resolved_protected_roots
        )
        if matches_protected_path or within_protected_root:
            # A report reached through an alias is still an input file. Only
            # the report's own pathname can be safely atomically replaced.
            alias_of_protected_path = any(
                matches_protected(candidate)
                and (
                    destination_parent_name != candidate_cache[candidate][0]
                )
                for candidate in protected_paths
            )
            if alias_of_protected_path or not is_promptrecon_report(destination, expected_format=fmt):
                raise ValueError(f"refusing to overwrite protected input/state file: {destination}")

        destination.parent.mkdir(parents=True, exist_ok=True)
        existing_mode = destination_stat.st_mode if destination_stat is not None else None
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
