"""Safe, previewable remediation for literal Python assignments."""

from __future__ import annotations

import ast
import copy
import hashlib
import io
import os
import re
import stat
import tempfile
import tokenize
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
    source_sha256: str
    st_dev: int | None = None
    st_ino: int | None = None
    has_bom: bool = False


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


def _physical_lines(text: str) -> list[str]:
    """Split source only at Python physical line endings, preserving them."""
    lines: list[str] = []
    start = 0
    index = 0
    while index < len(text):
        if text[index] == "\r":
            end = index + 1
            if end < len(text) and text[end] == "\n":
                end += 1
            lines.append(text[start:end])
            start = end
            index = end
        elif text[index] == "\n":
            end = index + 1
            lines.append(text[start:end])
            start = end
            index = end
        else:
            index += 1
    if start < len(text):
        lines.append(text[start:])
    return lines


def _preferred_newline(text: str) -> str:
    match = re.search(r"\r\n|\r|\n", text)
    return match.group(0) if match is not None else "\n"


def _verify_semantic_patch(
    original_text: str,
    patched_text: str,
    filename: str,
    *,
    line_number: int,
    env_var: str,
    added_import: bool,
    import_line: int | None,
) -> None:
    """Ensure the patch changes only the selected assignment and optional import."""
    original_tree = _parse_source(original_text, filename)
    patched_tree = _parse_source(patched_text, filename)
    candidates = [
        node for node in ast.walk(original_tree)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.lineno == line_number
    ]
    # The planner accepts exactly one simple, single-line assignment on this line.
    candidates = [
        node for node in candidates
        if node.lineno == node.end_lineno
        and node.value is not None
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            or isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
        )
    ]
    if len(candidates) != 1:
        raise ValueError("cannot verify patched assignment semantics")

    expected_tree = copy.deepcopy(original_tree)
    expected_candidates = [
        node for node in ast.walk(expected_tree)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and node.lineno == candidates[0].lineno
        and node.col_offset == candidates[0].col_offset
        and type(node) is type(candidates[0])
    ]
    if len(expected_candidates) != 1:
        raise ValueError("cannot verify patched assignment semantics")
    expected_candidates[0].value = ast.parse(f'os.environ["{env_var}"]', mode="eval").body

    if added_import:
        expected_index = _module_import_index(original_tree, _physical_lines(original_text))
        if import_line != expected_index + 1:
            raise ValueError("patched import is not at the expected module position")
        statement_index = 0
        if expected_tree.body:
            first = expected_tree.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                statement_index = 1
        while statement_index < len(expected_tree.body):
            statement = expected_tree.body[statement_index]
            if not isinstance(statement, ast.ImportFrom) or statement.module != "__future__":
                break
            statement_index += 1
        expected_tree.body.insert(statement_index, ast.parse("import os\n").body[0])
    elif import_line is not None:
        raise ValueError("unexpected import position in patch preview")

    if ast.dump(expected_tree, include_attributes=False) != ast.dump(patched_tree, include_attributes=False):
        raise ValueError("patched Python source does not match the approved semantic change")


def _binds_os(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "os" and isinstance(node.ctx, (ast.Store, ast.Del))
    if isinstance(node, ast.ExceptHandler):
        return node.name == "os"
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == "os"
    if isinstance(node, ast.MatchAs):
        return node.name == "os"
    if isinstance(node, ast.MatchStar):
        return node.name == "os"
    if isinstance(node, ast.MatchMapping):
        return node.rest == "os"
    if isinstance(node, ast.Import):
        return any(
            (alias.asname == "os")
            or (alias.asname is None and alias.name.split(".", 1)[0] == "os")
            for alias in node.names
        )
    if isinstance(node, ast.ImportFrom):
        return any(alias.asname == "os" or (alias.asname is None and alias.name == "os") for alias in node.names)
    return False


def _outer_scope_expressions(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda,
) -> list[ast.expr]:
    """Return expressions evaluated where a definition or lambda is created."""
    type_param_exprs: list[ast.expr] = []
    for param in getattr(node, "type_params", ()):
        bound = getattr(param, "bound", None)
        if isinstance(bound, ast.expr):
            type_param_exprs.append(bound)
        default_value = getattr(param, "default_value", None)
        if isinstance(default_value, ast.expr):
            type_param_exprs.append(default_value)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args
        expressions = [*node.decorator_list, *type_param_exprs, *args.defaults]
        expressions.extend(default for default in args.kw_defaults if default is not None)
        expressions.extend(
            argument.annotation
            for argument in [*args.posonlyargs, *args.args, *args.kwonlyargs]
            if argument.annotation is not None
        )
        if args.vararg is not None and args.vararg.annotation is not None:
            expressions.append(args.vararg.annotation)
        if args.kwarg is not None and args.kwarg.annotation is not None:
            expressions.append(args.kwarg.annotation)
        if node.returns is not None:
            expressions.append(node.returns)
        return expressions
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *type_param_exprs, *node.bases, *(keyword.value for keyword in node.keywords)]
    expressions = list(node.args.defaults)
    expressions.extend(default for default in node.args.kw_defaults if default is not None)
    return expressions


def _scope_binds_os(scope: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> bool:
    """Inspect one scope without attributing nested function/class bodies to it."""
    def visit(node: ast.AST) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return _binds_os(node) or any(visit(expr) for expr in _outer_scope_expressions(node))
        if isinstance(node, ast.Lambda):
            return any(visit(expr) for expr in _outer_scope_expressions(node))
        if _binds_os(node):
            return True
        return any(visit(child) for child in ast.iter_child_nodes(node))

    return any(visit(statement) for statement in scope.body)


def _module_binds_os(tree: ast.Module, *, before_line: int | None) -> bool:
    """Find module bindings, including bindings nested in module control flow."""
    def visit(node: ast.AST) -> bool:
        node_lineno = getattr(node, "lineno", None)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            binds_here = (
                not isinstance(node, ast.Lambda)
                and (before_line is None or node_lineno is None or node_lineno <= before_line)
                and _binds_os(node)
            )
            return binds_here or any(visit(expr) for expr in _outer_scope_expressions(node))
        if before_line is not None and node_lineno is not None and node_lineno > before_line:
            return False
        # A conditional import is not a guaranteed import, but it still only
        # binds the imported module name and is not an unsafe reassignment.
        if isinstance(node, ast.Import):
            imports_os = any(
                (alias.asname is None and alias.name.split(".", 1)[0] == "os")
                or (alias.name == "os" and alias.asname == "os")
                for alias in node.names
            )
            rebinds_os = any(alias.asname == "os" and alias.name != "os" for alias in node.names)
            if imports_os and not rebinds_os:
                return False
        if _binds_os(node):
            return True
        return any(visit(child) for child in ast.iter_child_nodes(node))

    return any(visit(statement) for statement in tree.body)


def _module_os_import_before(tree: ast.Module, line_number: int) -> bool:
    return any(
        isinstance(node, ast.Import)
        and (node.end_lineno or node.lineno) < line_number
        and any(
            (alias.asname is None and alias.name.split(".", 1)[0] == "os")
            or (alias.name == "os" and alias.asname == "os")
            for alias in node.names
        )
        and not any(alias.asname == "os" and alias.name != "os" for alias in node.names)
        for node in tree.body
    )


def _ancestor_chain(tree: ast.AST, target: ast.AST) -> list[ast.AST]:
    parents: dict[ast.AST, ast.AST] = {}
    for parent_node in ast.walk(tree):
        for child in ast.iter_child_nodes(parent_node):
            parents[child] = parent_node
    chain = [target]
    while chain[-1] is not tree:
        parent_lookup = parents.get(chain[-1])
        if parent_lookup is None:
            raise ValueError("cannot safely determine assignment scope")
        chain.append(parent_lookup)
    return list(reversed(chain))


def _validate_os_scope(tree: ast.Module, assignment: ast.Assign | ast.AnnAssign, line_number: int) -> bool:
    if any(isinstance(node, ast.Global) and "os" in node.names for node in ast.walk(tree)):
        raise ValueError("cannot safely patch because module-level 'os' is dynamically rebound")
    chain = _ancestor_chain(tree, assignment)
    scopes = [node for node in chain if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    for scope in scopes:
        if any(getattr(param, "name", None) == "os" for param in getattr(scope, "type_params", ())):
            raise ValueError("cannot safely patch because 'os' is shadowed by a type parameter in enclosing scope")
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = scope.args
            parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            if args.vararg is not None:
                parameters.append(args.vararg)
            if args.kwarg is not None:
                parameters.append(args.kwarg)
            if any(parameter.arg == "os" for parameter in parameters):
                raise ValueError("cannot safely patch because 'os' is shadowed in enclosing scope")
        if _scope_binds_os(scope):
            raise ValueError("cannot safely patch because 'os' is bound or deleted in enclosing scope")

    in_function = any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for node in scopes)
    if _module_binds_os(tree, before_line=None if in_function else line_number):
        raise ValueError("cannot safely patch because module-level 'os' is rebound or shadowed")
    return _module_os_import_before(tree, line_number)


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

    path_stat = path.lstat()
    raw_text = path.read_bytes()
    has_bom = raw_text.startswith(b"\xef\xbb\xbf")
    source_bytes = raw_text[3:] if has_bom else raw_text
    try:
        text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Python source is not valid UTF-8: {path}") from exc

    lines = _physical_lines(text)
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
    has_module_import = _validate_os_scope(tree, assignment, line_number)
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
    preview_bytes = source_line_bytes[:value_start]
    if isinstance(assignment, ast.AnnAssign):
        annotation_literals = [
            node
            for node in ast.walk(assignment.annotation)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes))
            and node.lineno == node.end_lineno == line_number
            and node.col_offset is not None
            and node.end_col_offset is not None
        ]
        for node in sorted(annotation_literals, key=lambda item: item.col_offset, reverse=True):
            assert node.col_offset is not None and node.end_col_offset is not None
            placeholder = b'b"<redacted>"' if isinstance(node.value, bytes) else b'"<redacted>"'
            preview_bytes = (
                preview_bytes[: node.col_offset]
                + placeholder
                + preview_bytes[node.end_col_offset :]
            )
    preview_candidate = (preview_bytes + replacement + source_line_bytes[value_end:]).decode("utf-8").rstrip("\r\n")
    comment = next(
        (token for token in tokenize.generate_tokens(io.StringIO(preview_candidate).readline) if token.type == tokenize.COMMENT),
        None,
    )
    preview_line = preview_candidate[: comment.start[1]].rstrip() if comment is not None else preview_candidate

    patched_lines = list(lines)
    patched_lines[line_number - 1] = patched_line
    newline = _preferred_newline(text)
    added_import = not has_module_import
    import_line: int | None = None
    if added_import:
        import_index = _module_import_index(tree, lines)
        if import_index >= line_number:
            raise ValueError("cannot safely insert 'import os' before the patched assignment")
        if import_index == len(patched_lines) and patched_lines and not patched_lines[-1].endswith(("\n", "\r")):
            patched_lines[-1] += newline
        patched_lines.insert(import_index, f"import os{newline}")
        import_line = import_index + 1

    patched_text = "".join(patched_lines)
    _validate_patched_text(patched_text, str(path))
    _verify_semantic_patch(
        text,
        patched_text,
        str(path),
        line_number=line_number,
        env_var=env_var,
        added_import=added_import,
        import_line=import_line,
    )

    diff_lines = [f"--- {path}", f"+++ {path}"]
    if added_import:
        assert import_line is not None
        diff_lines.extend((f"@@ line {import_line} @@", "+import os"))
    diff_lines.extend((f"@@ line {line_number} @@", "-<redacted assignment>", f"+{preview_line}"))
    diff_preview = _redact_diff("\n".join(diff_lines), secret_value)
    if stat.S_ISLNK(path_stat.st_mode):
        diff_preview += "\nWarning: this path is a symbolic link; applying is not allowed."
    elif path_stat.st_nlink > 1:
        diff_preview += "\nWarning: this file has multiple hard links; applying is not allowed."

    return PatchPreview(
        path=path,
        line=line_number,
        env_var=env_var,
        added_import=added_import,
        import_line=import_line,
        replacement_line=replacement_line,
        patched_text=patched_text,
        diff_preview=diff_preview,
        source_sha256=hashlib.sha256(raw_text).hexdigest(),
        has_bom=has_bom,
        st_dev=path_stat.st_dev,
        st_ino=path_stat.st_ino,
    )


def apply_python_patch(preview: PatchPreview) -> None:
    """Atomically write a previously reviewed patch, preserving file mode."""
    try:
        current_stat = preview.path.lstat()
    except OSError as exc:
        raise ValueError(f"cannot apply patch because source file is unavailable: {preview.path}") from exc
    if stat.S_ISLNK(current_stat.st_mode):
        raise ValueError("cannot apply patch to a symbolic link")
    if current_stat.st_nlink > 1:
        raise ValueError("cannot apply patch to a file with multiple hard links")
    if (
        preview.st_dev is not None
        and current_stat.st_dev != preview.st_dev
        or preview.st_ino is not None
        and current_stat.st_ino != preview.st_ino
    ):
        raise ValueError("file identity changed since patch preview was generated")
    current_bytes = preview.path.read_bytes()
    if hashlib.sha256(current_bytes).hexdigest() != preview.source_sha256:
        raise ValueError(f"file changed since patch preview was generated: {preview.path}")
    if preview.has_bom and not current_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"file changed since patch preview was generated: {preview.path}")
    try:
        current_source_bytes = current_bytes[3:] if preview.has_bom else current_bytes
        current_text = current_source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Python source is not valid UTF-8: {preview.path}") from exc
    _validate_patched_text(preview.patched_text, str(preview.path))
    _verify_semantic_patch(
        current_text,
        preview.patched_text,
        str(preview.path),
        line_number=preview.line,
        env_var=preview.env_var,
        added_import=preview.added_import,
        import_line=preview.import_line,
    )
    existing_mode = preview.path.stat().st_mode
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("wb", dir=preview.path.parent, delete=False) as handle:
            temporary_path = Path(handle.name)
            if preview.has_bom:
                handle.write(b"\xef\xbb\xbf")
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
