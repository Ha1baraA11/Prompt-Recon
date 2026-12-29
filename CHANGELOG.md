# Changelog

## Unreleased

- Hardened report `--output` path protection on case-insensitive filesystems (macOS/Windows) by rejecting case variants of `.git/` segments and reserved `.gitignore`, `.promptignore`, `.promptrecon.toml`, and `.promptrecon.baseline.json` targets before creating directories.
- Hardened `promptrecon init` with `lstat()` target validation to refuse symlinks (including dangling symlinks), directories, non-regular files, and multi-hardlink files while preserving file modes on `--force`.
- Fixed Python AST remediation scope checks to reject function-local dotted `import os.*` bindings and Python 3.12+ PEP 695 type parameters named `os`, and redacted `bytes` literals inside `AnnAssign` annotation previews.
- Expanded built-in rule detection for Python `b""`/`r""`/`rb""`/`u""` and single-line triple-quoted secrets, YAML doubled single quotes (`''`), TOML literal trailing backslashes before apostrophe comments, SQLAlchemy driver database URLs, empty-username Redis URLs, quoted JSON `cloudflare_api_token` keys, and PGP private key blocks.
- Aligned `doctor` to report non-regular targets (such as FIFOs) and unreadable subdirectories consistently with `scan`, prechecked oversized staged/history Git blobs for binary NUL headers before counting `unverified_files`, and rejected conflicting legacy output flags (`--jsonl`/`--csv`/`--md`).

## 1.1.3 - 2026-12-15

- Expanded prefixed quoted and unquoted credential detection across `.env`, YAML, JSON, TOML, and Python for `generic_secret` and `env_secret`, including values containing opposite quotes, backslash escapes, and consecutive backslashes without bleeding across fields or matching string-concatenation templates.
- Added a shared non-blocking regular-file reader to prevent FIFO and special-file hangs in config, baseline, and ignore reads; `.promptrecon.toml` now supports a UTF-8 BOM.
- Added layered nested `.gitignore` and `.promptignore` evaluation for worktree scans, the Git index in `--staged`, and the current worktree snapshot in `--history`. Ignore loading is scoped to the requested scan or `doctor` target, compiles each effective ignore file once incrementally in O(n) time, normalizes UTF-8 BOMs, and updates Baseline `config_fingerprint` consistently.
- Protected nested `.gitignore` and `.promptignore` paths at every directory level inside the scanned project (including nonexistent nested subdirectories and path aliases) from `--output` report writes without creating empty directories.
- Aligned `doctor` preflight checks with `scan`, including exit code 2 for an explicitly missing `--baseline`, invalid `scan.exclude`, or invalid/non-regular in-scope ignore files.
- Fixed redacted Python patch previews to preserve complete expressions, strip only actual trailing comments, and redact string literals in type annotations; `--apply` preserves original annotations and comments.
- Fixed TOML literal backslash, escaped-quote-before-punctuation, and exact 8-character credential detection cases. Nested staged ignore files now prune top-down and produce worktree-consistent Baseline `config_fingerprint` values; directory and symlink-to-directory `.gitignore` / `.promptignore` paths are rejected consistently.

## 1.1.2 - 2026-12-14

- Reject non-regular baseline inputs before reading, including FIFO race protection, and have `doctor` report intact managed hooks that lack executable permission.
- Hardened managed Git hook integrity checks with SHA-256 verification and compatibility for prior templates. Install and uninstall refuse modified or unsafe hooks; forced installs make non-clobbering permission-preserving backups and write atomically. Symlinks, dangling symlinks, directories, special files, and multiply linked files are rejected and reported by `doctor`.
- Corrected Git history attribution for files introduced by merge commits, conflict resolutions, and merge renames by examining merge-parent diffs in topological order. Deletions are not treated as introductions, including in single-file history scans.
- Protected baseline writes from symlinks, directories, special files, and hardlinks while keeping read-only baseline operations symlink-compatible. Report output cannot target reserved project files, `max_file_size` is capped at 1 GiB, and verbose diagnostics identify whether config came from the Git index, a file, or built-in defaults.
- Hardened outer-scope AST checks: function, class, and lambda defaults, keyword defaults, decorators, annotations, bases, and class keywords are checked for `os` rebinding without attributing nested bodies to their enclosing scope.

## 1.1.1 - 2026-12-13

- Kept first-time partial baseline updates scope-unbounded until a full-worktree update establishes scope and config metadata; preserved explicitly unverified entries during legacy baseline migration.
- Preserved exact Git-history paths containing leading or trailing newlines through NUL-delimited output, resolved nested worktree symlinks from the correct project root, and kept every partial-update addition unverified until a full-scope scan observes it.
- Normalized UTF-8 BOM and LF/CRLF/CR line endings before scanning so line-anchored rules (including `env_secret`), allowlist comments, line numbers, and fingerprints stay consistent across platforms and scan sources, and tightened inline `promptrecon: allow` / `promptrecon: allow-next-line` directives to require token boundaries without cross-line or prefix bleed.
- Enforced strict input validation for explicit `--config` and scan `--baseline` paths (failing with exit code 2 when missing) and rejected custom `[[rule]]` IDs that collide with built-in rule IDs.
- Hardened Python AST remediation to split strictly on Python physical line terminators (`\r\n`, `\n`, `\r`), preserve UTF-8 BOMs, detect `os` shadowing across `match`/`case` bindings (`MatchAs`, `MatchStar`, `MatchMapping`), multi-alias imports, and AST nodes without `lineno`, verify pre/post-patch AST semantics (using `ast.parse` for Python 3.15 compatibility), and refuse `--apply` on symlinks, multi-hardlink files, or changed file identities.
- Improved Git staged and history scan consistency: separated filesystem root resolution from lexical Git target paths (ignoring worktree symlinks at the target), handled staged file typechanges (`T`) and skipped staged symlinks/submodules, switched staged batch reads to object IDs (supporting filenames containing newlines), reconstructed newline-safe history paths from authoritative NUL-delimited Git outputs, validated and disambiguated `--ref` with `--` separators when ref names match file or directory paths, read implicit `.promptrecon.toml`/`.gitignore`/`.promptignore` from the Git index in `--staged` mode, and supported scanning deleted/renamed historical or index-only target paths without requiring the file in the worktree.
- Resolved `baseline_owner_root()` via the nearest existing ancestor directory (blocking cross-project writes even into nonexistent nested subdirectories) and added Baseline v2 optional `config_fingerprint`, per-entry `unverified_entries`, strict lowercase 64-hex / non-boolean version validation, mutually exclusive `baseline --staged`/`--history`, unified `audit`/`diff`/`update`/`prune` status handling across repeated config changes, single-snapshot ignore file reads, and `unverified_files` tracking (including files growing past `max_file_size` during read).
- Optimized ordered `scanned_paths` deduplication to O(1) per path in worktree/staged/history scanners, cached destination resolution/metadata checks in `reporters.py`, and added deterministic regression tests for 1,000-file scans and high-density matches.
- Protected report destinations with an `lstat()` check, refusing live or dangling symlinks, directories, special files, and multi-hardlink files while preserving atomic writes and the no-per-candidate-stat path for new outputs. Console and rule-list tables now render dynamic text literally, and SARIF artifact URIs percent-encode special and Unicode path characters; JSON and JSONL retain raw paths.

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
