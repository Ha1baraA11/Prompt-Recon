# Changelog

## 1.1.1 - 2026-12-13

- Normalized UTF-8 BOM and LF/CRLF/CR line endings before scanning so line-anchored rules (including `env_secret`), allowlist comments, line numbers, and fingerprints stay consistent across platforms and scan sources.
- Enforced strict input validation for explicit `--config` and scan `--baseline` paths (failing with exit code 2 when missing) and rejected custom `[[rule]]` IDs that collide with built-in rule IDs.
- Hardened Python AST remediation to split strictly on Python physical line terminators (`\r\n`, `\n`, `\r`), verify pre/post-patch AST semantics (using `ast.parse` for Python 3.15 compatibility), and refuse `--apply` on symlinks, multi-hardlink files, or changed file identities.
- Improved Git staged and history scan consistency: handled staged file typechanges (`T`), skipped staged symlinks/submodules, surfaced staged blob read errors, read implicit `.promptrecon.toml`/`.gitignore`/`.promptignore` from the Git index in `--staged` mode, and supported scanning deleted/renamed historical or index-only target paths without requiring the file in the worktree.
- Resolved `baseline_owner_root()` via the nearest existing ancestor directory (blocking cross-project writes even into nonexistent nested subdirectories) and added Baseline v2 optional `config_fingerprint` plus `unverified_files` tracking so config changes, legacy baselines lacking a config fingerprint, or oversized unverified text files safely block `prune`, preserve entries on `update`, and report conservative `unverified` counts in `audit`.
- Optimized ordered `scanned_paths` deduplication to O(1) per path in worktree/staged/history scanners, cached destination resolution/metadata checks in `reporters.py`, and added deterministic regression tests for 1,000-file scans and high-density matches.

## 1.1.0 - 2026-12-13

- Hardened scan reliability with target validation, clearer incomplete-scan errors, single-file scanning, and atomic baseline/config/remediation writes. Corrected baseline update semantics and added baseline audit, diff, and prune operations.
- Unified `ScanContext` for project-relative paths, stable fingerprints, and default config/baseline resolution across worktree, subdirectory, single-file, staged, and history scans. Git staged/history targets stay within the requested scope. Baseline v2 stores scope metadata while remaining compatible with v1 files; partial-scope `prune` (including subdirectory scans) and cross-project `prune`/`update`/`create` mutations are refused, partial `update` retains out-of-scope entries, and `audit` labels them `out_of_scope`.
- Hardened report and baseline safety: reports write atomically and cannot overwrite scan inputs, configs, baselines, `.git/` paths, symlinks, or hardlinks. Existing reports are replaceable only when their full structure matches the requested format; other existing files inside the scanned project are protected. Zero-hit JSONL reports can be updated idempotently.
- Made AST remediation validate import scope and ordering, reject unsafe `global os` rebinding, redact trailing comments from previews while preserving comments on disk, and reject apply when a SHA-256 check detects edits since preview. Git history now resolves renamed paths—including moves into ignored paths—with per-path introducing commits and single-pass blob matching. Hooks honor `core.hooksPath` and resolve scan context dynamically in linked worktrees.
- Fixed the `init` TOML literal regex template and unified strict rule/config validation, including `secret_group` bounds, non-boolean integer checks, empty-match rejection, and `doctor` warnings for unknown `disable_rules`. Bounded worktree reads and indexed match lookup with `bisect`.
- Reworked built-in detection as packaged TOML catalogs and expanded the offline catalog to 34 rules across AI providers, Git hosting, cloud and infrastructure, databases, messaging, deployment, and generic configuration. Added overlapping-match deduplication, PEM fingerprinting, and consistent redaction.
- Improved Git history performance by batching staged and historical blob reads through `git cat-file --batch` and resolving introducing commits lazily only for matching objects.
- Added `init`, `doctor`, and `rules list`; added single-file scans, `--min-severity`, `--fail-on`, `--verbose`, `--quiet`, and clearer `--version` support.
- Unified report generation for console, JSON, JSONL, CSV, Markdown, and SARIF 2.1.0, including corrected CSV output, SARIF severity mapping, and stdout streaming.
- Made Python remediation AST-based and preview-first. Applying a patch validates with `ast.parse` and `compile`, inserts `import os` safely when needed, and preserves permissions and line endings.
- Removed coverage omissions and enforced true package-wide coverage of 90% or higher. Expanded CI to Python 3.10–3.15 plus macOS and Windows checks, and added installed-wheel smoke tests. Source distributions now include the test suite and hook helper scripts and are unpacked and tested in CI and release builds. Release automation verifies tag and package versions and runs quality gates before building and publishing; package metadata also advertises Python 3.14 and 3.15 support.

## 1.0.0 - 2026-07-10

- Rebuilt the scanner around typed findings, offline provider rules, entropy-aware filtering, and safe redaction.
- Added worktree, staged-blob, Git history, baseline, SARIF, and managed hook workflows.
- Migrated packaging to `pyproject.toml` and removed unshipped experimental runtime modules.
- Made automatic remediation preview-only unless `--apply` is explicitly requested.
