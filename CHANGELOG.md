# Changelog

## 1.1.0 - 2026-12-13

- Hardened scan reliability with target validation, clearer incomplete-scan errors, single-file scanning, and atomic baseline/config/remediation writes. Corrected baseline update semantics and added baseline audit, diff, and prune operations.
- Reworked built-in detection as packaged TOML catalogs and expanded the offline catalog to 34 rules across AI providers, Git hosting, cloud and infrastructure, databases, messaging, deployment, and generic configuration. Added overlapping-match deduplication, PEM fingerprinting, and consistent redaction.
- Improved Git history performance by batching staged and historical blob reads through `git cat-file --batch` and resolving introducing commits lazily only for matching objects.
- Added `init`, `doctor`, and `rules list`; added single-file scans, `--min-severity`, `--fail-on`, `--verbose`, `--quiet`, and clearer `--version` support.
- Unified report generation for console, JSON, JSONL, CSV, Markdown, and SARIF 2.1.0, including corrected CSV output, SARIF severity mapping, and stdout streaming.
- Made Python remediation AST-based and preview-first. Applying a patch validates with `ast.parse` and `compile`, inserts `import os` safely when needed, and preserves permissions and line endings.
- Removed coverage omissions and enforced true package-wide coverage of 90% or higher. Expanded CI to Python 3.10–3.15 plus macOS and Windows checks, and added installed-wheel smoke tests. Release automation now verifies tag and package versions and runs quality gates before building and publishing; package metadata also advertises Python 3.14 and 3.15 support.

## 1.0.0 - 2026-07-10

- Rebuilt the scanner around typed findings, offline provider rules, entropy-aware filtering, and safe redaction.
- Added worktree, staged-blob, Git history, baseline, SARIF, and managed hook workflows.
- Migrated packaging to `pyproject.toml` and removed unshipped experimental runtime modules.
- Made automatic remediation preview-only unless `--apply` is explicitly requested.
