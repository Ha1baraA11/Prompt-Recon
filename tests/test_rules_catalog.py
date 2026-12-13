from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pathspec
import pytest

from promptrecon.config import load_config
from promptrecon.core import fingerprint, match_content, scan_worktree
from promptrecon.git import scan_history, scan_staged
from promptrecon.models import ScanOptions
from promptrecon.rules.defaults import builtin_rules


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("trailing_newline", [False, True])
@pytest.mark.parametrize("bom", [False, True])
def test_builtin_line_rules_normalize_newlines_bom_and_trailing_newline(
    newline: str, trailing_newline: bool, bom: bool,
):
    token = "EnvValue_" + "A1B2C3D4"  # promptrecon: allow
    lines = [f"SERVICE_API_KEY={token}", f'api_key = "{token}"']
    content = newline.join(lines) + (newline if trailing_newline else "")
    if bom:
        content = "\ufeff" + content

    selected = tuple(rule for rule in builtin_rules() if rule.id in {"env_secret", "generic_secret"})
    matches = match_content(content, selected)
    observed = [(match.rule.id, match.line, match.secret) for match in matches]

    assert observed == [("env_secret", 1, token), ("generic_secret", 2, token)]
    assert {fingerprint(match.rule.id, "settings.env", match.secret) for match in matches} == {
        fingerprint("env_secret", "settings.env", token),
        fingerprint("generic_secret", "settings.env", token),
    }


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("trailing_newline", [False, True])
@pytest.mark.parametrize("bom", [False, True])
def test_allow_comments_stay_aligned_after_normalization(newline: str, trailing_newline: bool, bom: bool):
    token = "AllowValue_" + "A1B2C3D4"  # promptrecon: allow
    content = newline.join([
        f"SERVICE_API_KEY={token}  # promptrecon: allow",
        f"SERVICE_API_KEY={token}",
        "# promptrecon: allow-next-line",
        f"SERVICE_API_KEY={token}",
        f"SERVICE_API_KEY={token}",
    ])
    if trailing_newline:
        content += newline
    if bom:
        content = "\ufeff" + content

    matches = match_content(content, builtin_rules())
    assert [(match.rule.id, match.line) for match in matches] == [
        ("env_secret", 2), ("env_secret", 5),
    ]


def test_allow_and_allow_next_line_have_distinct_line_scopes():
    token_a = "FirstValue_" + "A1B2C3D4"
    token_b = "SecondValue_" + "E5F6G7H8"
    current_line = f"SERVICE_API_KEY={token_a}  # promptrecon: allow"
    next_line = f"SERVICE_API_KEY={token_b}"
    matches = match_content("\n".join((current_line, next_line)), builtin_rules())
    assert [(match.rule.id, match.line) for match in matches] == [("env_secret", 2)]

    next_line_marker = "\n".join((
        f"SERVICE_API_KEY={token_a}  # promptrecon: allow-next-line",
        f"SERVICE_API_KEY={token_b}",
    ))
    matches = match_content(next_line_marker, builtin_rules())
    assert [(match.rule.id, match.line) for match in matches] == [("env_secret", 1)]


@pytest.mark.parametrize("marker", [
    "promptrecon: allowlist",
    "promptrecon: allowed",
    "promptrecon: allow_all",
    "mypromptrecon: allow",
])
def test_allowlist_prefix_similar_text_does_not_suppress_lines(marker: str):
    token_a = "FirstValue_" + "A1B2C3D4"
    token_b = "SecondValue_" + "E5F6G7H8"
    content = "\n".join((
        f"SERVICE_API_KEY={token_a}  # {marker}",
        f"SERVICE_API_KEY={token_b}",
    ))
    matches = match_content(content, builtin_rules())
    assert [(match.rule.id, match.line) for match in matches] == [("env_secret", 1), ("env_secret", 2)]


@pytest.mark.parametrize("separator", ["\f", "\u2028", "\u2029", "\v"])
def test_unicode_separators_do_not_change_allowlist_line_mapping(separator: str):
    token = "UnicodeValue_A1B2C3D4"  # promptrecon: allow
    content = f"# note{separator}# promptrecon: allow-next-line\nSERVICE_API_KEY={token}"
    matches = match_content(content, builtin_rules())
    assert matches == []


def test_private_key_rule_reports_same_line_for_normalized_newlines():
    material = "MIIE" + "A" * 48
    content = "-----BEGIN PRIVATE KEY-----\r" + material + "\r-----END PRIVATE KEY-----"  # promptrecon: allow
    matches = match_content(content, builtin_rules())
    private_keys = [match for match in matches if match.rule.id == "private_key"]
    assert len(private_keys) == 1
    assert private_keys[0].line == 1


@pytest.mark.parametrize("path", [None, Path("/definitely/missing/promptrecon.toml")])
def test_load_config_can_require_an_explicit_file(path: Path | None):
    with pytest.raises(ValueError, match="config does not exist"):
        load_config(path, require_exists=True)


@pytest.mark.parametrize("rule_id", [rule.id for rule in builtin_rules()])
def test_custom_rules_cannot_reuse_a_builtin_rule_id(tmp_path: Path, rule_id: str):
    config = tmp_path / "collision.toml"
    config.write_text(
        f'[[rule]]\nid = "{rule_id}"\ndescription = "collision"\npattern = "SYNTHETIC-[A-Z]{{8}}"\n',
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(ValueError, match="conflicts with built-in rule"):
        load_config(config)


@pytest.mark.parametrize("newline", [b"\n", b"\r\n", b"\r"])
@pytest.mark.parametrize("trailing_newline", [False, True])
@pytest.mark.parametrize("bom", [False, True])
def test_worktree_staged_and_history_findings_match_for_normalized_blobs(
    tmp_path: Path, newline: bytes, trailing_newline: bool, bom: bool,
):
    root = tmp_path / "repo"
    root.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q"], cwd=root, env=env, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Prompt Recon Test"], cwd=root, env=env, check=True)
    subprocess.run(["git", "config", "user.email", "promptrecon@example.invalid"], cwd=root, env=env, check=True)
    subprocess.run(["git", "commit", "--allow-empty", "-qm", "initial"], cwd=root, env=env, check=True, capture_output=True)

    token_a = b"EnvValue_" + b"A1B2C3D4"
    token_b = b"Generic_" + b"E5F6G7H8"
    lines = [
        b"SERVICE_API_KEY=" + token_a,
        b'api_key = "' + token_b + b'"',
        b"-----BEGIN PRIVATE KEY-----",  # promptrecon: allow
        b"MIIE" + b"A" * 48,
        b"-----END PRIVATE KEY-----",
    ]
    raw = newline.join(lines) + (newline if trailing_newline else b"")
    if bom:
        raw = b"\xef\xbb\xbf" + raw
    source = root / "settings.txt"
    source.write_bytes(raw)
    subprocess.run(["git", "add", "settings.txt"], cwd=root, env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-qm", "add normalized fixture"], cwd=root, env=env, check=True, capture_output=True)

    options = ScanOptions(root)
    rules = builtin_rules()
    ignore = pathspec.GitIgnoreSpec.from_lines([".git/"])
    worktree = scan_worktree(options, rules, ignore)
    history = scan_history(root, options, rules, ignore)
    subprocess.run(["git", "reset", "--soft", "HEAD^"], cwd=root, env=env, check=True, capture_output=True)
    staged = scan_staged(root, options, rules, ignore)
    expected = [("env_secret", 1), ("generic_secret", 2), ("private_key", 3)]
    for result in (worktree, staged, history):
        assert [(item.rule_id, item.line) for item in result.findings] == expected
    assert [item.fingerprint for item in worktree.findings] == [item.fingerprint for item in staged.findings]
    assert [item.fingerprint for item in worktree.findings] == [item.fingerprint for item in history.findings]
