<p align="center">
  <img src="assets/logo.png" alt="Prompt-Recon logo" width="200">
</p>

<h1 align="center">Prompt-Recon</h1>

<p align="center">
  <strong>Offline Secret Detection for Developers and AI-Assisted Workflows</strong><br>
  Inspect worktrees, staged blobs, and reachable Git history without sending candidates anywhere.
</p>

<p align="center">
  <a href="https://github.com/Ha1baraA11/Prompt-Recon/actions/workflows/ci.yml"><img src="https://github.com/Ha1baraA11/Prompt-Recon/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/Ha1baraA11/Prompt-Recon/commits/main"><img src="https://img.shields.io/github/last-commit/Ha1baraA11/Prompt-Recon" alt="Last commit"></a>
  <img src="https://img.shields.io/badge/python-3.10--3.15-3776AB?logo=python&logoColor=white" alt="Python 3.10 to 3.15">
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/Ha1baraA11/Prompt-Recon?color=green" alt="MIT license"></a><br>
  <img src="https://img.shields.io/badge/mode-100%25%20offline-2EA043" alt="100% offline">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0969DA" alt="SARIF 2.1.0">
  <a href="https://docs.astral.sh/ruff/"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
  <a href="https://mypy-lang.org/"><img src="https://img.shields.io/badge/mypy-checked-2A6DB2" alt="Checked with mypy"></a>
</p>

<p align="center">
  <a href="./README.zh-CN.md">简体中文</a> · <a href="./README.zh-TW.md">繁體中文</a> · <a href="./README_ja.md">日本語</a> · <a href="./README_ko.md">한국어</a> · <a href="./README_es.md">Español</a> · <a href="./README_pt-BR.md">Português</a> · <a href="./README_ru.md">Русский</a> · <a href="./README_fr.md">Français</a> · <a href="./README_de.md">Deutsch</a>
</p>

---

Prompt-Recon is an offline-first secret scanner for source code and AI-assisted development workflows. It scans local files, staged Git blobs, and reachable Git history. Candidate values stay on your machine; console and machine-readable reports redact matches, and baselines store fingerprints only.

## Features

- Scans worktrees, individual files, staged content, and reachable local Git history without checking out old revisions.
- Uses one project context for stable project-relative paths and fingerprints across worktree, subdirectory, single-file, staged, and history scans.
- Resolves default config and baseline files from that project context, scopes staged and history targets consistently, and prevents pruning a baseline from another project.
- Includes 34 offline built-in rules. Run `promptrecon rules list` for their IDs and descriptions.
- Supports layered nested `.gitignore` and `.promptignore` rules, TOML configuration, custom data-only rules, inline allow markers, and fingerprint-only baselines.
- Writes console, JSON, JSONL, CSV, Markdown, and SARIF 2.1.0 reports with redacted match values.
- Provides AST-checked, preview-first remediation for eligible single-line Python string assignments.

## Requirements

- Python 3.10–3.15
- Git for staged and history scans

## Install

```bash
python -m pip install git+https://github.com/Ha1baraA11/Prompt-Recon.git
```

## Quick start

```bash
# Create a starter configuration, check the local setup, and inspect the rules
promptrecon init
promptrecon doctor
promptrecon rules list

# Scan a repository or a single file
promptrecon scan .
promptrecon scan path/to/file.py

# Scan staged content or history reachable from a ref
promptrecon scan --staged
promptrecon scan --history --ref main

# Filter the report and set the severity that makes the command fail
promptrecon scan . --min-severity high
promptrecon scan . --fail-on high

# Write reports to a file, or stream a machine-readable report to stdout
promptrecon scan . --format json --output -
promptrecon scan . --format jsonl --output results.jsonl
promptrecon scan . --format csv --output results.csv
promptrecon scan . --format markdown --output results.md
promptrecon scan . --format sarif --output results.sarif

# Choose concise or diagnostic console output; print the installed version
promptrecon scan . --quiet
promptrecon scan . --verbose
promptrecon --version
```

The supported `--format` values are `console`, `json`, `jsonl`, `csv`, `markdown`, and `sarif`. Machine-readable formats require `--output`; use `--output -` to write the report to standard output. `--min-severity` filters findings before they are reported and considered for the exit status. `--fail-on` makes findings at that severity or higher return exit code 1; without it, any reported finding returns 1.

## Report Output

File reports are written atomically. Prompt-Recon refuses to overwrite scan inputs, configuration or baseline files, paths inside `.git/`, symlinks (including dangling links), directories, special files, and files with multiple hardlinks. It also protects existing files inside the scanned project from `--output`; an existing report can be updated only when its structure matches the requested format. Zero-hit JSONL reports are supported for repeated scans. Console paths are displayed literally, SARIF artifact URIs are percent-encoded, and JSON/JSONL keep raw paths.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings that block the selected `--fail-on` threshold. |
| `1` | One or more reported findings meet the `--fail-on` threshold; without a threshold, any reported finding returns 1. |
| `2` | Scan could not complete, including a missing target, unreadable file or directory, invalid config or baseline, or Git/runtime error. |

## Baselines

Baselines let a team track reviewed findings without storing their values. Each entry is a fingerprint. The create, update, and prune operations write through a temporary file and atomically replace the baseline.

```bash
promptrecon baseline create .
promptrecon baseline update .
promptrecon baseline audit .
promptrecon baseline prune .
promptrecon baseline diff .
```

- `create` writes fingerprints for current findings. It refuses to overwrite an existing file unless `--force` is supplied.
- `update` retains fingerprints that are still present, adds new findings, and removes stale entries. If no baseline exists, it creates one.
- `audit` reports active, stale, and new findings; it returns 1 when new findings are present.
- `prune` removes stale entries while leaving newly discovered findings unbaselined.
- `diff` reports the active, stale, and new fingerprint delta without modifying the baseline.

Baseline v2 records the scan scope and remains compatible with v1 baselines, which are loaded without scope metadata. Its optional `unverified_entries` list tracks fingerprints that could not be verified safely across configuration changes or partial scans. Every finding added by a partial-scope `update` stays unverified until a full-scope scan observes it; partial updates also preserve earlier unverified entries. `prune` requires a full worktree scan and is refused for subdirectory, staged, history, or single-file scopes, or when unverified entries remain. Partial-scope `update` preserves entries outside the scanned scope, and `audit` and `diff` share the same active, stale, unverified, out-of-scope, and new classification.

A first partial `update` leaves an uninitialized or v1 baseline without a saved scope, so a later full-worktree `update` can establish `worktree/.` and its config fingerprint. During that legacy migration, entries previously marked unverified remain protected until a full scan observes them.

The default path is `.promptrecon.baseline.json`; select another with `--baseline path/to/baseline.json`. An explicitly selected config or baseline must exist and validate; a missing path is an input error rather than a request to use defaults. Baseline v2 also records a fingerprint of the effective config and ignore-file inputs. `prune` is blocked when that fingerprint is missing or differs, or when oversized files could not be verified. Baseline commands can also scan staged content or Git history using `--staged` or `--history --ref main`. Nested `.gitignore` and `.promptignore` files are evaluated by directory and scoped to the scan target: worktree scans use current files, staged scans use the Git index snapshot, and history scans use the current worktree snapshot. For staged scans without `--config`, `.promptrecon.toml`, `.gitignore`, and `.promptignore` are read from the Git index, so unstaged edits to those files do not affect staged results. Ignore files normalize UTF-8 BOMs; scanned text also normalizes UTF-8 BOMs and LF, CRLF, or CR line endings for consistent matches, allowlist handling, line numbers, and fingerprints.

## Configuration

Run `promptrecon init` to create `.promptrecon.toml`. The starter file and [`.promptrecon.toml.example`](./.promptrecon.toml.example) show the default settings. Copy the example or start with this complete configuration:

```toml
[scan]
# Git-ignore-style paths and patterns to exclude from scans.
exclude = ["vendor/", "generated/**"]
# Built-in or custom rule IDs to disable.
disable_rules = []
# Maximum file size to scan, in bytes. The default is 2097152 (2 MiB).
max_file_size = 2097152

# Add one or more data-only custom rules.
[[rule]]
id = "internal_token"
description = "Internal service token"
pattern = "\\bint_[A-Za-z0-9]{24,}\\b"
severity = "high"
confidence = 0.9
# Optional capture group that contains the value to redact and fingerprint.
# secret_group = 1
```

`exclude` and `disable_rules` are lists of strings. `max_file_size` must be a positive integer. Each `[[rule]]` requires `id`, `description`, and a valid regular-expression `pattern`; `severity` can be `low`, `medium`, `high`, or `critical`, and `confidence` is optional. Custom rules are declarative TOML and do not execute Python code. Root and nested `.gitignore` and `.promptignore` rules are honored. `doctor` checks scan preflight inputs, including `scan.exclude` and root or nested ignore files; an explicitly selected missing `--baseline` or invalid/non-regular ignore input returns exit code 2.

## Built-in rules

The 34 built-in offline rules cover AI providers, Git hosting, cloud and infrastructure, databases, messaging and deployment services, and configuration or source formats. They include provider credentials, private keys, JWTs, credential-bearing database URLs, webhooks, generic credential assignments, and high-entropy candidates. Run `promptrecon rules list` for the complete current list and use `--format json` for machine-readable rule metadata.

## Handling false positives

- Add `# promptrecon: allow` to the finding line, or `# promptrecon: allow-next-line` to the preceding line, for an intentional literal; these directives require token boundaries and are not triggered by longer lookalike words.
- Add paths or patterns to `.promptignore` to exclude them using Git-ignore-style syntax.
- Add a rule ID to `[scan].disable_rules` when a rule is not appropriate for the repository.
- Review and baseline accepted findings with `promptrecon baseline create` or `update`; the baseline contains fingerprints, not secret text.

## Safe Python remediation

`promptrecon patch` previews a proposed change and does not write by default. It handles only a single-line Python assignment whose value is a string literal. Previews preserve complete Python expressions, redact string literals in type annotations, and omit true trailing comments; applying a patch preserves the original annotations, comments, UTF-8 BOM, line endings, and permissions, and refuses symlink or hardlink targets. Review the diff before adding `--apply`:

```bash
promptrecon patch settings.py --line 12 --env-var SERVICE_TOKEN
promptrecon patch settings.py --line 12 --env-var SERVICE_TOKEN --apply
```

Before writing, `--apply` validates the result with `ast.parse` and `compile`, including safe import scope and ordering. It rejects unsafe `global os` rebinding. Scope checks inspect expressions evaluated by function, class, and lambda definitions—including defaults, decorators, annotations, bases, and class keywords—without treating nested bodies as enclosing-scope bindings. Previews redact trailing comments while the applied file preserves them. Apply checks the file's SHA-256 against the preview and aborts if it changed. When needed, the patcher inserts a module-level `import os` after a shebang, encoding declaration, module docstring, and any `__future__` imports. It writes atomically while preserving file permissions and existing line endings. The patcher does not copy the original value into the replacement.

## Git Hooks

`promptrecon hook install` and `uninstall` resolve Git's configured `core.hooksPath`, including hooks stored for linked worktrees. Managed hooks are checked against a SHA-256 digest; modified or unsafe hooks are preserved, and forced installs create non-clobbering backups before atomic replacement. Symlinks, special files, and multiply linked files are rejected. A shared hook resolves its scan context from the active worktree at run time. History scanning follows renames and merge commits, including conflict resolutions, without crediting deletions as introductions.

Baseline writes reject symlinks and hardlinks, while read-only baseline operations can still inspect symlink paths. Report output protects reserved project files—including nested `.gitignore` and `.promptignore` paths at any directory level inside the project—and `scan.max_file_size` is limited to 1 GiB. Verbose diagnostics identify whether configuration came from the Git index, a file, or built-in defaults.

## GitHub Actions and SARIF

This workflow scans on pushes and pull requests, writes a SARIF report, and uploads it to GitHub code scanning. The upload step runs after findings so the report is still available when the scan returns 1.

```yaml
name: Prompt-Recon

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: python -m pip install promptrecon
      - name: Scan and create SARIF report
        run: promptrecon scan . --format sarif --output promptrecon.sarif
      - name: Upload SARIF to GitHub code scanning
        if: always() && hashFiles('promptrecon.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: promptrecon.sarif
```

## Scope and limitations

Prompt-Recon is offline-only: it does not send candidate values to a service and does not verify whether a credential is valid over the network. Detection is based on local patterns and heuristics, so unusual or transformed credentials may be missed and some matches may need review. The automatic AST patch is limited to single-line Python string-literal assignments; it does not rewrite multiline expressions or other languages.

## Project layout

| Path | Purpose |
| --- | --- |
| `promptrecon/core.py` | Worktree scanning, ignores, and file guards |
| `promptrecon/git.py` | Staged blob and reachable history scanning |
| `promptrecon/reporters.py` | Console, JSON, JSONL, CSV, Markdown, and SARIF output |
| `promptrecon/remediation.py` | Preview-first AST-based Python patching |
| `promptrecon/baseline.py` | Fingerprint-only baseline lifecycle |
| `promptrecon/config.py` | TOML settings and custom rules |
| `promptrecon/rules/` | Built-in TOML catalogs and rule loading |
| `promptrecon/cli.py` | Command-line interface |
| `tests/` | Unit and integration tests |

## Contributing and security

See [CONTRIBUTING.md](./CONTRIBUTING.md) for development setup and [SECURITY.md](./SECURITY.md) for private vulnerability reporting and supported versions.

## License

MIT. See [LICENSE](./LICENSE) and [CHANGELOG](./CHANGELOG.md).
