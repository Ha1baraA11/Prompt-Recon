import ast
import hashlib
import os
import stat
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from promptrecon.remediation import PatchPreview, apply_python_patch, plan_python_patch


def _patch_cli(path: Path, *options: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "promptrecon", "patch", str(path), *options],
        capture_output=True,
        text=True,
    )


def test_indented_function_assignment_gets_module_import_and_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "settings.py"
    path.write_text('def load():\n    token = "fixture"\n    return token\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=2)

    assert preview.added_import
    assert preview.import_line == 1
    assert preview.replacement_line == '    token = os.environ["SECURE_PROMPT_KEY"]'
    assert preview.patched_text.startswith("import os\ndef load():\n")
    compile(preview.patched_text, str(path), "exec")
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-environment")
    namespace: dict[str, object] = {}
    exec(compile(preview.patched_text, str(path), "exec"), namespace)
    assert namespace["load"]() == "from-environment"  # type: ignore[operator]


def test_called_function_before_later_os_import_gets_early_import_and_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "settings.py"
    path.write_text(
        'def read():\n    token = "fixture"\n    return token\n'
        'value = read()\nimport os\n',
        encoding="utf-8",
        newline="\n",
    )  # promptrecon: allow

    preview = plan_python_patch(path, line=2)

    assert preview.added_import
    assert preview.import_line == 1
    assert preview.patched_text.startswith("import os\ndef read():\n")
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-environment")
    namespace: dict[str, object] = {}
    exec(compile(preview.patched_text, str(path), "exec"), namespace)
    assert namespace["value"] == "from-environment"


def test_import_respects_shebang_encoding_docstring_and_future_import(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text(
        '#!/usr/bin/env python3\n'
        '# -*- coding: utf-8 -*-\n'
        '"""A module docstring."""\n'
        "from __future__ import annotations\n"
        'token: str = "fixture"\n',
        encoding="utf-8",
        newline="\n",
    )  # promptrecon: allow

    preview = plan_python_patch(path, line=5)

    assert preview.import_line == 5
    assert preview.patched_text.splitlines()[:6] == [
        "#!/usr/bin/env python3",
        "# -*- coding: utf-8 -*-",
        '"""A module docstring."""',
        "from __future__ import annotations",
        "import os",
        'token: str = os.environ["SECURE_PROMPT_KEY"]',
    ]
    compile(preview.patched_text, str(path), "exec")


@pytest.mark.parametrize(
    ("source", "target_line"),
    [
        ('"""import os is only documentation"""\ntoken = "fixture"\n', 2),
        ('# import os is only a comment\ntoken = "fixture"\n', 2),
    ],
)
def test_textual_import_mentions_do_not_suppress_real_import(
    tmp_path: Path, source: str, target_line: int
):
    path = tmp_path / "settings.py"
    path.write_text(source, encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=target_line)

    assert preview.added_import
    tree = ast.parse(preview.patched_text)
    assert sum(
        1
        for node in tree.body
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name == "os"
    ) == 1


def test_existing_top_level_os_import_is_not_duplicated(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('import os\ntoken = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=2)

    assert not preview.added_import
    assert preview.import_line is None
    assert preview.patched_text.count("import os") == 1


def test_late_module_import_is_moved_before_assignment_and_executes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "settings.py"
    path.write_text('token = "fixture"\nimport os\n', encoding="utf-8", newline="\n")

    preview = plan_python_patch(path, line=1)

    assert preview.added_import
    assert preview.import_line == 1
    assert preview.patched_text.startswith('import os\ntoken = os.environ["SECURE_PROMPT_KEY"]\n')
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-environment")
    namespace: dict[str, object] = {}
    exec(compile(preview.patched_text, str(path), "exec"), namespace)
    assert namespace["token"] == "from-environment"


@pytest.mark.parametrize(
    "source",
    [
        'def load(os):\n    token = "fixture"\n',
        'def load():\n    os = 1\n    token = "fixture"\n',
        'os = 1\ntoken = "fixture"\n',
        'def load():\n    values = [os for os in ()]\n    token = "fixture"\n',
        'def load():\n    import other as os\n    token = "fixture"\n',
        'def load():\n    del os\n    token = "fixture"\n',
    ],
)
def test_shadowed_os_is_rejected_without_changing_file(tmp_path: Path, source: str):
    path = tmp_path / "settings.py"
    path.write_text(source, encoding="utf-8", newline="\n")
    original = path.read_bytes()

    with pytest.raises(ValueError, match="os"):
        plan_python_patch(path, line=source.splitlines().index(next(line for line in source.splitlines() if "token =" in line)) + 1)

    assert path.read_bytes() == original


@pytest.mark.parametrize("source", [
    'import os, sys as os\ntoken = "fixture"\n',
    'import sys as os, os\ntoken = "fixture"\n',
    'match value:\n    case [*os]:\n        pass\ntoken = "fixture"\n',
    'match value:\n    case {**os}:\n        pass\ntoken = "fixture"\n',
    'match value:\n    case os:\n        pass\ntoken = "fixture"\n',
    'def load():\n    match value:\n        case [*os]:\n            pass\n    token = "fixture"\n',
    'def load():\n    match value:\n        case {**os}:\n            pass\n    token = "fixture"\n',
    'def load():\n    match value:\n        case os:\n            pass\n    token = "fixture"\n',
    'class Settings:\n    match value:\n        case [*os]:\n            pass\n    token = "fixture"\n',
    'class Settings:\n    match value:\n        case {**os}:\n            pass\n    token = "fixture"\n',
    'class Settings:\n    match value:\n        case os:\n            pass\n    token = "fixture"\n',
])
def test_match_patterns_and_multi_alias_imports_shadowing_os_are_rejected(tmp_path: Path, source: str):
    path = tmp_path / "settings.py"
    path.write_text(source, encoding="utf-8", newline="\n")
    original = path.read_bytes()
    target_line = source.splitlines().index(next(line for line in source.splitlines() if "token =" in line)) + 1

    with pytest.raises(ValueError, match="os"):
        plan_python_patch(path, line=target_line)

    assert path.read_bytes() == original


def test_global_os_is_rejected(tmp_path: Path):
    path = tmp_path / "settings.py"
    source = 'def read():\n    global os\n    token = "fixture"\n'
    path.write_text(source, encoding="utf-8", newline="\n")

    with pytest.raises(ValueError, match="module-level 'os' is dynamically rebound"):
        plan_python_patch(path, line=3)


def test_conditional_import_does_not_satisfy_module_import_requirement(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('if flag:\n    import os\ntoken = "fixture"\n', encoding="utf-8", newline="\n")

    preview = plan_python_patch(path, line=3)

    assert preview.added_import
    assert preview.import_line == 1
    assert preview.patched_text.startswith("import os\nif flag:\n")


def test_from_os_import_does_not_bind_os_name(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('from os import environ\ntoken = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=2)

    assert preview.added_import
    assert preview.patched_text.startswith("import os\nfrom os import environ\n")


def test_apply_preserves_crlf_and_executable_permissions(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_bytes(b'token = "fixture"\r\n')  # promptrecon: allow
    path.chmod(0o755)
    expected_mode = stat.S_IMODE(path.stat().st_mode)
    preview = plan_python_patch(path, line=1)

    assert preview.patched_text == 'import os\r\ntoken = os.environ["SECURE_PROMPT_KEY"]\r\n'
    apply_python_patch(preview)

    assert path.read_bytes() == b'import os\r\ntoken = os.environ["SECURE_PROMPT_KEY"]\r\n'
    assert stat.S_IMODE(path.stat().st_mode) == expected_mode
    if os.name != "nt":
        assert expected_mode == 0o755
    assert all(line.endswith(b"\r\n") for line in path.read_bytes().splitlines(keepends=True))


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("has_import", [False, True])
def test_apply_preserves_utf8_bom_newlines_permissions_and_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, newline: bytes, has_import: bool,
):
    path = tmp_path / "settings.py"
    source_lines = ([b"import os"] if has_import else []) + [b'token = "fixture"']
    original = b"\xef\xbb\xbf" + newline.join(source_lines) + newline
    path.write_bytes(original)
    path.chmod(0o750)
    expected_mode = stat.S_IMODE(path.stat().st_mode)

    preview = plan_python_patch(path, line=len(source_lines))

    assert preview.has_bom
    assert preview.added_import is (not has_import)
    apply_python_patch(preview)
    patched_bytes = path.read_bytes()
    assert patched_bytes.startswith(b"\xef\xbb\xbf")
    if newline == b"\n":
        assert b"\r\n" not in patched_bytes
    else:
        assert b"\r\n" in patched_bytes
    assert all(part.endswith(newline) for part in patched_bytes[3:].splitlines(keepends=True))
    assert stat.S_IMODE(path.stat().st_mode) == expected_mode
    if os.name != "nt":
        assert expected_mode == 0o750
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-environment")
    namespace: dict[str, object] = {}
    exec(compile(patched_bytes, str(path), "exec"), namespace)
    assert namespace["token"] == "from-environment"


def test_type_annotated_assignment_is_patched(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('token: str = "fixture"  # retain comment\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=1)

    assert preview.replacement_line == 'token: str = os.environ["SECURE_PROMPT_KEY"]  # retain comment'
    assert preview.patched_text == (
        'import os\ntoken: str = os.environ["SECURE_PROMPT_KEY"]  # retain comment\n'
    )


def test_utf8_byte_offsets_preserve_non_ascii_target_and_comment(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('π = "fixture"  # keep 雪\n', encoding="utf-8", newline="\n")

    preview = plan_python_patch(path, line=1)

    assert preview.replacement_line == 'π = os.environ["SECURE_PROMPT_KEY"]  # keep 雪'
    assert preview.patched_text == 'import os\nπ = os.environ["SECURE_PROMPT_KEY"]  # keep 雪\n'
    assert '+π = os.environ["SECURE_PROMPT_KEY"]' in preview.diff_preview
    assert "keep 雪" not in preview.diff_preview


def test_preview_hides_trailing_comment_and_apply_preserves_it(tmp_path: Path):
    path = tmp_path / "settings.py"
    source = 'token = "fixture"  # alt = "second-private-val"\n'
    path.write_text(source, encoding="utf-8", newline="\n")

    preview = plan_python_patch(path, line=1)

    assert "second-private-val" not in preview.diff_preview
    assert "alt =" not in preview.diff_preview
    assert "+token = os.environ[" in preview.diff_preview
    assert preview.replacement_line.endswith('# alt = "second-private-val"')
    apply_python_patch(preview)
    assert path.read_text(encoding="utf-8") == 'import os\ntoken = os.environ["SECURE_PROMPT_KEY"]  # alt = "second-private-val"\n'


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ('token = """multi-line\nvalue"""\n', 1),
        ('a = "x"; b = 1\n', 1),
        ("token = 42\n", 1),
        ("token = \n", 1),
    ],
)
def test_invalid_assignments_fail_without_changing_bytes_or_mode(
    tmp_path: Path, source: str, line: int
):
    path = tmp_path / "invalid.py"
    path.write_text(source, encoding="utf-8", newline="\n")  # promptrecon: allow
    path.chmod(0o640)
    original_bytes = path.read_bytes()
    original_mode = stat.S_IMODE(path.stat().st_mode)

    with pytest.raises(ValueError):
        plan_python_patch(path, line=line)

    result = _patch_cli(path, "--line", str(line), "--apply")
    assert result.returncode == 2
    assert path.read_bytes() == original_bytes
    assert stat.S_IMODE(path.stat().st_mode) == original_mode


def test_invalid_utf8_and_bad_environment_name_are_rejected(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_bytes(b'token = "fixture"\n\xff')
    with pytest.raises(ValueError, match="UTF-8"):
        plan_python_patch(path, line=1)

    path.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    with pytest.raises(ValueError, match="env_var"):
        plan_python_patch(path, line=1, env_var="bad-name")


def test_legacy_snippet_must_select_exactly_one_line(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('first = "fixture"\nsecond = "sample"\n', encoding="utf-8", newline="\n")

    preview = plan_python_patch(path, snippet="second =")
    assert preview.line == 2
    with pytest.raises(ValueError, match="exactly one line"):
        plan_python_patch(path, snippet="=")


def test_cli_preview_is_redacted_and_read_only(tmp_path: Path):
    path = tmp_path / "settings.py"
    raw_secret = "sensitive-demo-value-42"  # promptrecon: allow
    path.write_text(f'token = "{raw_secret}"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    path.chmod(0o640)
    original_bytes = path.read_bytes()
    original_mode = stat.S_IMODE(path.stat().st_mode)

    preview = _patch_cli(path, "--line", "1", "--env-var", "TOKEN")

    assert preview.returncode == 0
    assert raw_secret not in preview.stdout
    assert "-<redacted assignment>" in preview.stdout
    assert '+token = os.environ["TOKEN"]' in preview.stdout
    assert path.read_bytes() == original_bytes
    assert stat.S_IMODE(path.stat().st_mode) == original_mode


def test_diff_redacts_secret_retained_in_trailing_comment(tmp_path: Path):
    path = tmp_path / "settings.py"
    raw_secret = "sensitive-demo-value-42"  # promptrecon: allow
    path.write_text(f'token = "{raw_secret}"  # {raw_secret}\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=1)

    assert raw_secret not in preview.diff_preview
    assert raw_secret in preview.replacement_line


@pytest.mark.parametrize(
    ("source", "expected_preview"),
    [
        ('token = ("fixture")\n', '+token = (os.environ["SECURE_PROMPT_KEY"])'),
        ('token = (("fixture"))\n', '+token = ((os.environ["SECURE_PROMPT_KEY"]))'),
        (
            'token = (("fixture"))  # trailing comment\n',
            '+token = ((os.environ["SECURE_PROMPT_KEY"]))',
        ),
        ('token: str = ("fixture")\n', '+token: str = (os.environ["SECURE_PROMPT_KEY"])'),
        (
            'token: "' + "Sec" + "ret#Type" + '" = ("fixture")  # annotation comment\n',
            '+token: "<redacted>" = (os.environ["SECURE_PROMPT_KEY"])',
        ),
        (
            'προσωρινό = (("fixture"))  # retain 雪\n',
            '+προσωρινό = ((os.environ["SECURE_PROMPT_KEY"]))',
        ),
    ],
)
def test_preview_preserves_expression_suffix_and_redacts_annotation_strings(
    tmp_path: Path, source: str, expected_preview: str
):
    path = tmp_path / "settings.py"
    path.write_text(source, encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=1)

    assert expected_preview in preview.diff_preview
    assert "annotation comment" not in preview.diff_preview
    assert "retain 雪" not in preview.diff_preview
    if '"<redacted>"' in expected_preview:
        assert '"<redacted>"' in preview.diff_preview
    original_suffix = source.split('"fixture"', 1)[1].rstrip("\n")
    assert preview.replacement_line.endswith(original_suffix)
    assert path.read_text(encoding="utf-8") == source
    compile(preview.patched_text, str(path), "exec")

    if "annotation comment" in source:
        apply_python_patch(preview)
        applied = path.read_text(encoding="utf-8")
        assert applied.endswith('  # annotation comment\n')
        assert ("Sec" + "ret#Type") in applied


def test_preview_assignment_expression_ast_matches_applied_assignment(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('token = ((("fixture")))  # keep this\n', encoding="utf-8", newline="\n")  # promptrecon: allow

    preview = plan_python_patch(path, line=1)
    preview_line = next(line[1:] for line in preview.diff_preview.splitlines() if line.startswith("+token ="))
    preview_assignment = ast.parse(preview_line).body[0]
    preview_expression = ast.dump(preview_assignment.value, include_attributes=False)

    apply_python_patch(preview)
    applied_assignment = next(
        node for node in ast.parse(path.read_text(encoding="utf-8")).body if isinstance(node, ast.Assign)
    )

    assert preview_expression == ast.dump(applied_assignment.value, include_attributes=False)
    assert path.read_text(encoding="utf-8").endswith("  # keep this\n")


def test_apply_revalidates_preview_before_touching_file(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    original_bytes = path.read_bytes()
    preview = plan_python_patch(path, line=1)
    forged_preview: PatchPreview = replace(preview, patched_text=preview.patched_text + "not valid python !!!")

    with pytest.raises(ValueError):
        apply_python_patch(forged_preview)

    assert path.read_bytes() == original_bytes


def test_preview_records_source_digest_and_refuses_concurrent_edit(tmp_path: Path):
    path = tmp_path / "settings.py"
    original = b'token = "fixture"\n'
    path.write_bytes(original)
    preview = plan_python_patch(path, line=1)
    assert preview.source_sha256 == hashlib.sha256(original).hexdigest()

    path.write_bytes(original + b"# user edit\n")
    with pytest.raises(ValueError, match="file changed since patch preview"):
        apply_python_patch(preview)
    assert path.read_bytes() == original + b"# user edit\n"


def test_apply_cleans_temporary_file_when_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "settings.py"
    path.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    original_bytes = path.read_bytes()
    preview = plan_python_patch(path, line=1)

    def fail_replace(_source: object, _destination: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        apply_python_patch(preview)

    assert path.read_bytes() == original_bytes
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("separator", ["\f", "\u2028", "\u2029", "\v", "\x85"])
def test_non_physical_separators_in_comment_do_not_shift_assignment_line(
    tmp_path: Path, separator: str
):
    path = tmp_path / "settings.py"
    comment = f"# intact{separator}comment"
    source = f'{comment}\ntoken = "fixture"\n'
    path.write_text(source, encoding="utf-8", newline="")  # promptrecon: allow

    preview = plan_python_patch(path, line=2)

    assert preview.line == 2
    assert preview.patched_text.endswith('token = os.environ["SECURE_PROMPT_KEY"]\n')
    assert comment in preview.patched_text
    apply_python_patch(preview)
    result = path.read_text(encoding="utf-8")
    assert comment in result
    assert 'token = os.environ["SECURE_PROMPT_KEY"]' in result
    assert 'token = "fixture"' not in result


def test_apply_rejects_syntactically_valid_forged_semantic_patch(tmp_path: Path):
    path = tmp_path / "settings.py"
    path.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    original = path.read_bytes()
    preview = plan_python_patch(path, line=1)
    forged = replace(
        preview,
        patched_text='import os\ntoken = os.environ["OTHER_KEY"]\n',
    )

    with pytest.raises(ValueError, match="semantic"):
        apply_python_patch(forged)
    assert path.read_bytes() == original


def test_symlink_can_be_previewed_but_not_applied(tmp_path: Path):
    target = tmp_path / "target.py"
    link = tmp_path / "settings.py"
    target.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    try:
        link.symlink_to(target)
    except OSError as exc:
        if os.name == "nt":
            pytest.skip(f"symlink creation is unavailable: {exc}")
        raise
    target_before = target.read_bytes()
    link_before = os.readlink(link)

    preview = plan_python_patch(link, line=1)

    assert "symbolic link" in preview.diff_preview
    with pytest.raises(ValueError, match="symbolic link"):
        apply_python_patch(preview)
    assert target.read_bytes() == target_before
    assert os.readlink(link) == link_before


def test_hardlink_can_be_previewed_but_not_applied(tmp_path: Path):
    path = tmp_path / "settings.py"
    other = tmp_path / "alias.py"
    path.write_text('token = "fixture"\n', encoding="utf-8", newline="\n")  # promptrecon: allow
    try:
        os.link(path, other)
    except OSError as exc:
        if os.name == "nt":
            pytest.skip(f"hardlink creation is unavailable: {exc}")
        raise
    original = path.read_bytes()

    preview = plan_python_patch(path, line=1)

    assert "multiple hard links" in preview.diff_preview
    with pytest.raises(ValueError, match="multiple hard links"):
        apply_python_patch(preview)
    assert path.read_bytes() == original
    assert other.read_bytes() == original


def test_apply_refuses_changed_file_identity_with_same_bytes(tmp_path: Path):
    path = tmp_path / "settings.py"
    replacement = tmp_path / "replacement.py"
    original = b'token = "fixture"\n'
    path.write_bytes(original)
    preview = plan_python_patch(path, line=1)
    replacement.write_bytes(original)
    replacement.replace(path)

    with pytest.raises(ValueError, match="identity changed"):
        apply_python_patch(preview)
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "definition",
    [
        "def outer(value=(os := None)):\n    pass\n",
        "def outer(*, value=(os := None)):\n    pass\n",
        "@(os := (lambda function: function))\ndef outer():\n    pass\n",
        "@(os := (lambda cls: cls))\nclass Outer:\n    pass\n",
        "class Outer((os := object)):\n    pass\n",
        "class Outer(metaclass=(os := type)):\n    pass\n",
        "callback = lambda value=(os := None): value\n",
    ],
    ids=["default", "kw-default", "function-decorator", "class-decorator", "class-base", "class-keyword", "lambda-default"],
)
@pytest.mark.parametrize("enclosing_scope", [False, True], ids=["module", "function"])
def test_outer_scope_definition_expressions_reject_os_rebinding(
    tmp_path: Path, definition: str, enclosing_scope: bool
):
    content = definition + 'token = "fixture"\n'
    if enclosing_scope:
        content = "def enclosing():\n" + "".join(
            "    " + line for line in content.splitlines(keepends=True)
        )
    path = tmp_path / "settings.py"
    path.write_text(content, encoding="utf-8", newline="\n")  # promptrecon: allow
    target_line = content.splitlines().index('    token = "fixture"' if enclosing_scope else 'token = "fixture"') + 1

    with pytest.raises(ValueError, match="'os' is bound or deleted|module-level 'os'"):
        plan_python_patch(path, line=target_line)


def test_os_binding_in_unrelated_nested_function_body_allows_apply_and_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "settings.py"
    path.write_text(
        'def unrelated():\n    import os\n'
        'token = "fixture"\n',
        encoding="utf-8",
        newline="\n",
    )  # promptrecon: allow
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-environment")

    preview = plan_python_patch(path, line=3)
    apply_python_patch(preview)
    namespace: dict[str, object] = {}
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), namespace)
    assert namespace["token"] == "from-environment"


def test_python_patch_handles_embedded_quotes_and_escaped_trailing_backslashes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    value = "credential's \"quoted\" part " + "\\" * 2
    path = tmp_path / "settings.py"
    path.write_text(
        "api_key = " + repr(value) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    preview = plan_python_patch(path, line=1)

    assert value not in preview.diff_preview
    assert value not in preview.replacement_line
    compile(preview.patched_text, str(path), "exec")
    monkeypatch.setenv("SECURE_PROMPT_KEY", "replacement-value")
    apply_python_patch(preview)

    namespace: dict[str, object] = {}
    exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), namespace)
    assert namespace["api_key"] == "replacement-value"
    assert value not in path.read_text(encoding="utf-8")


def test_dotted_os_import_in_function_is_rejected_while_aliased_and_module_imports_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    unsafe = tmp_path / "unsafe.py"
    unsafe.write_text(
        "def get_token():\n"
        '    token = "fixture"\n'
        "    import os.path\n"
        "    return token, os.path.sep\n",
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(ValueError, match="'os' is bound or deleted"):
        plan_python_patch(unsafe, line=2)

    aliased = tmp_path / "aliased.py"
    aliased.write_text(
        "def get_token():\n"
        '    token = "fixture"\n'
        "    import os.path as path_mod\n"
        "    return token, path_mod.sep\n",
        encoding="utf-8",
        newline="\n",
    )
    monkeypatch.setenv("SECURE_PROMPT_KEY", "from-env")
    preview = plan_python_patch(aliased, line=2)
    apply_python_patch(preview)
    namespace: dict[str, object] = {}
    exec(compile(aliased.read_text(encoding="utf-8"), str(aliased), "exec"), namespace)
    assert callable(namespace["get_token"])
    assert namespace["get_token"]() == ("from-env", os.path.sep)

    module_dotted = tmp_path / "module_dotted.py"
    module_dotted.write_text(
        "import os.path\n"
        'token = "fixture"\n',
        encoding="utf-8",
        newline="\n",
    )
    dotted_preview = plan_python_patch(module_dotted, line=2)
    assert not dotted_preview.added_import
    apply_python_patch(dotted_preview)
    module_ns: dict[str, object] = {}
    exec(compile(module_dotted.read_text(encoding="utf-8"), str(module_dotted), "exec"), module_ns)
    assert module_ns["token"] == "from-env"


def test_pep695_type_param_named_os_is_rejected(tmp_path: Path):
    import sys

    if sys.version_info < (3, 12):
        pytest.skip("PEP 695 type parameters require Python 3.12+")

    for name, source in (
        ("func.py", 'def get_token[os]():\n    token = "fixture"\n    return token\n'),
        ("async_func.py", 'async def get_token[os]():\n    token = "fixture"\n    return token\n'),
        ("cls.py", 'class Box[os]:\n    token = "fixture"\n'),
    ):
        path = tmp_path / name
        path.write_text(source, encoding="utf-8", newline="\n")
        with pytest.raises(ValueError, match="type parameter"):
            plan_python_patch(path, line=2)


def test_annotated_assignment_preview_redacts_bytes_annotation_literals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    secret = "secret" + "_value_1234"
    meta = "extra_meta_" + "987654321"
    path = tmp_path / "annotated_bytes.py"
    path.write_text(
        "from typing import Annotated\n"
        f'token: Annotated[str, b"{meta}"] = "{secret}"\n',
        encoding="utf-8",
        newline="\n",
    )

    preview = plan_python_patch(path, line=2)

    assert meta not in preview.diff_preview
    assert secret not in preview.diff_preview
    assert 'b"<redacted>"' in preview.diff_preview
    monkeypatch.setenv("SECURE_PROMPT_KEY", "safe")
    apply_python_patch(preview)
    assert f'b"{meta}"' in path.read_text(encoding="utf-8")
