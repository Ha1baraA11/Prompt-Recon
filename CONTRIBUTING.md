# Contributing

## Local setup and checks

Use a supported Python version and install the project with its development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Before submitting a change, run the project checks:

```bash
ruff check .
python -m mypy promptrecon
python -m pytest --cov=promptrecon --cov-fail-under=90
python -m build
```

## Adding built-in rules

Built-in rules are data-only TOML entries. Add provider-specific credentials to `promptrecon/rules/providers.toml` and generic credentials or format-oriented patterns to `promptrecon/rules/generic.toml`. Follow the existing rule fields (`id`, `description`, `pattern`, `severity`, and optional `confidence` or `secret_group`).

Add coverage in `tests/test_rules.py` for a positive match, a negative near-match, realistic placeholders that should not match, redaction of matched values, and overlap deduplication when rules match the same text. Keep the rule narrowly scoped and verify that reports never expose the matched value.

## Synthetic secret hygiene

Never commit real credentials or copied production values. Build synthetic test fixtures dynamically where practical. If a literal is required to test a detector, mark the line with `# promptrecon: allow` and confirm that `promptrecon scan .` completes without findings. Avoid placing secret-shaped values in examples, documentation, or test output.
