"""Safe, previewable remediation for literal Python assignments."""

from __future__ import annotations

import ast
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PatchPreview:
    """A validated patch plan that can be reviewed before it is applied."""

    path: Path
    line: int
    env_var: str
    added_import: bool
    import_line: int | None
    replacement_line: str
    patched_text: str
    diff_preview: str


_ENV_VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_ENCODING_COOKIE_RE = re.compile(r"coding[:=]\s*[-\w.]+")


def _parse_source(text: str, filename: str) -> ast.Module:
    try:
        return ast.parse(text, filename=filename)
    except (SyntaxError, ValueError) as exc:
        message = exc.msg if isinstance(exc, SyntaxError) else str(exc)
        raise ValueError(f"Python source is invalid: {message}") from exc


def _validate_patched_text(text: str, filename: str) -> None:
    try:
        ast.parse(text, filename=filename)
        compile(text, filename, "exec")
    except (SyntaxError, TypeError, ValueError) as exc:
        message = exc.msg if isinstance(exc, SyntaxError) else str(exc)
        raise ValueError(f"patched Python source is invalid: {message}") from exc


def _has_module_os_import(tree: ast.Module) -> bool:
    for node in tree.body:
        if not isinstance(node, ast.Import):
            continue
        if any(alias.name == "os" and (alias.asname is None or alias.asname == "os") for alias in node.names):
            return True
    return False


def _module_import_index(tree: ast.Module, lines: list[str]) -> int:
    """Return the 0-based line index for a legal module-level import."""
    index = 0
    for line_index, source_line in enumerate(lines[:2]):
        line = source_line.rstrip("\r\n")
        if (line_index == 0 and line.startswith("#!")) or (
            line.lstrip().startswith("#") and _ENCODING_COOKIE_RE.search(line) is not None
        ):
            index = max(index, line_index + 1)

    statements = tree.body
    statement_index = 0
    if statements:
        first = statements[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            index = max(index, first.end_lineno or first.lineno)
            statement_index = 1

    for node in statements[statement_index:]:
        if not isinstance(node, ast.ImportFrom) or node.module != "__future__":
            break
        index = max(index, node.end_lineno or node.lineno)

    return min(index, len(lines))


def _redact_diff(diff_preview: str, secret_value: str) -> str:
    if not secret_value or secret_value not in diff_preview:
        return diff_preview

    marker_character = next(
        (
            character
            for character in ("~", "*", "^", "!", "?", "§", "◆")
            if character not in secret_value
        ),
        None,
    )
    if marker_character is None:
        marker_character = next(
            chr(codepoint) for codepoint in range(0xE000, 0xF900) if chr(codepoint) not in secret_value
        )
        marker = marker_character * 8
    else:
        marker = marker_character * 8
    return diff_preview.replace(secret_value, marker)


def plan_python_patch(
    path: Path,
    *,
    line: int | None = None,
    snippet: str | None = None,
    env_var: str = "SECURE_PROMPT_KEY",
) -> PatchPreview:
    """Plan and validate a literal assignment replacement without writing it."""
    if _ENV_VAR_RE.fullmatch(env_var) is None:
        raise ValueError("env_var must match ^[A-Z_][A-Z0-9_]*$")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Python source path is not a regular file: {path}")

    raw_text = path.read_bytes()
    try:
        text = raw_text.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Python source is not valid UTF-8: {path}") from exc

    lines = text.splitlines(keepends=True)
    line_number = line
    if line_number is None and snippet is not None:
        matches = [index for index, source_line in enumerate(lines, 1) if snippet in source_line]
        if len(matches) != 1:
            raise ValueError("legacy snippet must identify exactly one line; use --line instead")
        line_number = matches[0]
    if line_number is None or line_number < 1 or line_number > len(lines):
        raise ValueError("line must identify an existing Python assignment line")

    tree = _parse_source(text, str(path))
    candidates: list[ast.Assign | ast.AnnAssign] = []
    statements_on_line: list[ast.stmt] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.stmt) or node.lineno != line_number:
            continue
        statements_on_line.append(node)
        if isinstance(node, ast.Assign):
            if (
                len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and node.lineno == node.end_lineno == line_number
            ):
                candidates.append(node)
        elif isinstance(node, ast.AnnAssign):
            if (
                isinstance(node.target, ast.Name)
                and node.value is not None
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and node.lineno == node.end_lineno == line_number
            ):
                candidates.append(node)

    if len(candidates) != 1 or len(statements_on_line) != 1:
        raise ValueError("line must contain exactly one single-line string assignment")

    assignment = candidates[0]
    assert isinstance(assignment.value, ast.Constant)
    secret_value = assignment.value.value
    assert isinstance(secret_value, str)
    source_line = lines[line_number - 1]
    source_line_bytes = source_line.encode("utf-8")
    value_start = assignment.value.col_offset
    value_end = assignment.value.end_col_offset
    replacement = f'os.environ["{env_var}"]'.encode()
    patched_line = (source_line_bytes[:value_start] + replacement + source_line_bytes[value_end:]).decode("utf-8")
    replacement_line = patched_line.rstrip("\r\n")

    patched_lines = list(lines)
    patched_lines[line_number - 1] = patched_line
    newline = "\r\n" if "\r\n" in text else "\n"
    added_import = not _has_module_os_import(tree)
    import_line: int | None = None
    if added_import:
        import_index = _module_import_index(tree, lines)
        if import_index == len(patched_lines) and patched_lines and not patched_lines[-1].endswith(("\n", "\r")):
            patched_lines[-1] += newline
        patched_lines.insert(import_index, f"import os{newline}")
        import_line = import_index + 1

    patched_text = "".join(patched_lines)
    _validate_patched_text(patched_text, str(path))

    diff_lines = [f"--- {path}", f"+++ {path}"]
    if added_import:
        assert import_line is not None
        diff_lines.extend((f"@@ line {import_line} @@", "+import os"))
    diff_lines.extend((f"@@ line {line_number} @@", "-<redacted assignment>", f"+{replacement_line}"))
    diff_preview = _redact_diff("\n".join(diff_lines), secret_value)

    return PatchPreview(
        path=path,
        line=line_number,
        env_var=env_var,
        added_import=added_import,
        import_line=import_line,
        replacement_line=replacement_line,
        patched_text=patched_text,
        diff_preview=diff_preview,
    )


def apply_python_patch(preview: PatchPreview) -> None:
    """Atomically write a previously reviewed patch, preserving file mode."""
    _validate_patched_text(preview.patched_text, str(preview.path))
    existing_mode = preview.path.stat().st_mode
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("wb", dir=preview.path.parent, delete=False) as handle:
            temporary_path = Path(handle.name)
            handle.write(preview.patched_text.encode("utf-8"))
        os.chmod(temporary_path, existing_mode)
        os.replace(temporary_path, preview.path)
    except BaseException:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
