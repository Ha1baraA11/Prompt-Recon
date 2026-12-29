from __future__ import annotations

import pytest

from promptrecon.core import _compile_rule, _is_placeholder, fingerprint, match_content, redact, scan_content
from promptrecon.models import Rule
from promptrecon.rules.defaults import builtin_rules


def _rule_cases() -> dict[str, tuple[str, str]]:
    entropy_value = "AbCdEfGh0123456789_-" * 3
    private_key = "-----BEGIN PRIVATE KEY-----\n" + "MIIE" + "a" * 48 + "\n-----END PRIVATE KEY-----"  # promptrecon: allow
    return {
        "aws_access_key": ("AKIA" + "A" * 16, "AKIA" + "A" * 15),
        "github_token": ("ghp_" + "a" * 30, "ghp_" + "a" * 29),
        "gitlab_token": ("glpat-" + "a" * 20, "glpat-" + "a" * 19),
        "openai_api_key": ("sk-proj-" + "a" * 20, "sk-ant-" + "a" * 24),
        "anthropic_api_key": ("sk-ant-api03-" + "a" * 24, "sk-ant-api3-" + "a" * 7),
        "huggingface_token": ("hf_" + "a" * 20, "hf_" + "a" * 19),
        "slack_token": ("xoxb-" + "a" * 20, "xoxb-" + "a" * 19),
        "stripe_key": ("rk_live_" + "A" * 16, "sk_live_" + "A" * 15),
        "npm_token": ("npm_" + "a" * 20, "npm_" + "a" * 19),
        "pypi_token": ("pypi-" + "a" * 20, "pypi-" + "a" * 19),
        "google_api_key": ("AIza" + "A" * 35, "AIza" + "A" * 34),
        "private_key": (private_key, "ordinary PEM documentation without a key"),
        "jwt": (
            "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
            "eyJ" + "a" * 7 + "." + "b" * 12 + "." + "c" * 12,
        ),
        "database_url": (
            "redis://alice:" + "p" * 20 + "@cache.internal:6379/0",
            "postgresql://alice@db.internal/app",
        ),
        "openrouter_api_key": ("sk-or-v1-" + "a1" * 16, "sk-or-v1-" + "a1" * 15),
        "groq_api_key": ("gsk_" + "A" * 20, "gsk_" + "A" * 19),
        "xai_api_key": ("xai-" + "A" * 20, "xai-" + "A" * 19),
        "perplexity_api_key": ("pplx-" + "A" * 20, "pplx-" + "A" * 19),
        "replicate_api_token": ("r8_" + "A" * 20, "r8_" + "A" * 19),
        "alibaba_cloud_access_key": ("LTAI" + "A" * 12, "LTAI" + "A" * 11),
        "tencent_cloud_secret_id": ("AKID" + "A" * 32, "AKID" + "A" * 31),
        "azure_storage_connection_string": (
            "DefaultEndpointsProtocol=https;AccountName=sample;AccountKey=" + "A" * 24,
            "DefaultEndpointsProtocol=https;AccountName=sample;AccountKey=short",
        ),
        "cloudflare_api_token": (
            "cloudflare_api_token=" + "A" * 32,
            "cloudflare_account=" + "A" * 40,
        ),
        "supabase_token": ("sbp_" + "a" * 40, "sbp_" + "a" * 39),
        "slack_webhook": (
            "https://hooks.slack.com/services/TABC123/BDEF456/" + "a" * 24,
            "https://hooks.slack.com/services/TABC123/BDEF456/",
        ),
        "discord_webhook": (
            "https://canary.discordapp.com/api/webhooks/" + "1" * 18 + "/" + "a" * 30,
            "https://discord.com/api/webhooks/" + "1" * 18 + "/short",
        ),
        "telegram_bot_token": ("12345678:AA" + "a" * 33, "12345678:AA" + "a" * 32),
        "docker_pat": ("dckr_pat_" + "a" * 20, "dckr_pat_" + "a" * 19),
        "vercel_token": ("vercel_" + "a" * 20, "vercel_" + "a" * 19),
        "digitalocean_token": ("do" + "p_v1_" + "a" * 64, "do" + "p_v1_" + "a" * 63),
        "sendgrid_api_key": (
            "SG." + "a" * 16 + "." + "b" * 32,
            "SG." + "a" * 15 + "." + "b" * 32,
        ),
        "generic_secret": ('password = "' + "genericValue_" + "12345678" + '"', 'username = "ordinary-user-value"'),
        "env_secret": ("SERVICE_API_KEY=" + "envValue_" + "12345678", "SERVICE_NAME=" + "ordinary-value-1234"),
        "high_entropy": ('"' + entropy_value + '"', '"human readable ordinary sentence for a sample"'),
    }


@pytest.mark.parametrize("rule", builtin_rules(), ids=lambda rule: rule.id)
def test_each_builtin_rule_has_a_positive_and_realistic_negative(rule: Rule) -> None:
    positive, negative = _rule_cases()[rule.id]

    positive_findings = scan_content(positive, builtin_rules(), "sample.txt")
    negative_findings = scan_content(negative, builtin_rules(), "sample.txt")

    assert rule.id in {finding.rule_id for finding in positive_findings}
    assert rule.id not in {finding.rule_id for finding in negative_findings}


def test_extended_classic_and_fine_grained_gitlab_tokens_match() -> None:
    classic = "ghp_" + "a" * 30
    fine_grained = "github_pat_" + "b" * 22
    gitlab_variants = [prefix + "c" * 20 for prefix in ("glpat-", "glrt-", "gldt-", "gloath-")]

    findings = scan_content(" ".join([classic, fine_grained, *gitlab_variants]), builtin_rules(), "tokens.txt")

    assert [finding.rule_id for finding in findings].count("github_token") == 2
    assert [finding.rule_id for finding in findings].count("gitlab_token") == 4


@pytest.mark.parametrize("placeholder", ["${SECRET}", "{{ SECRET }}", "<API_KEY>", "$ENV_VAR", "your_token_here", "********", "xxxxxxxx"])
def test_placeholder_values_are_filtered(placeholder: str) -> None:
    text = "api_key = " + '"' + placeholder + '"'

    assert _is_placeholder(placeholder)
    assert scan_content(text, builtin_rules(), "settings.py") == []


def test_env_assignment_rejects_urls_booleans_paths_variables_and_comments() -> None:
    text = "\n".join([
        "API_KEY=https://example.invalid/path/to/key",
        "TOKEN=true",
        "SECRET=/var/run/secrets/application",
        "PASSWORD=./config/password.txt",
        "CONFIG_PASSWORD=config/secrets.txt",
        "AUTH_TOKEN=$TOKEN",
        "CLIENT_SECRET=${CLIENT_SECRET}",
        "# API_KEY=commented-out-value-that-is-not-a-secret",
    ])

    assert _is_placeholder("config/secrets.txt")
    assert scan_content(text, builtin_rules(), ".env") == []


def test_anthropic_openai_and_openrouter_overlaps_keep_only_specific_rule() -> None:
    anthropic = "sk-ant-" + "api03-" + "A" * 24
    openai = "sk-" + "proj-" + "A" * 24
    openrouter = "sk-or-v1-" + "a1" * 16

    for token, expected in (
        (anthropic, "anthropic_api_key"),
        (openai, "openai_api_key"),
        (openrouter, "openrouter_api_key"),
    ):
        findings = scan_content("api_key = " + '"' + token + '"', builtin_rules(), "settings.py")
        assert [finding.rule_id for finding in findings] == [expected]


def test_custom_provider_rule_wins_over_generic_and_entropy_rules() -> None:
    custom = Rule("custom_credential", "A custom credential", r"CUSTOM_[A-Z0-9]{8,}", severity=builtin_rules()[0].severity)
    findings = scan_content('secret = "CUSTOM_ABCDEFGH"', (*builtin_rules(), custom), "settings.py")  # promptrecon: allow

    assert [finding.rule_id for finding in findings] == ["custom_credential"]


def test_redaction_never_contains_detected_secret() -> None:
    secret = "gsk_" + "A" * 24
    findings = scan_content(secret, builtin_rules(), "token.txt")

    assert findings
    assert all(secret not in finding.redacted for finding in findings)
    assert all("A" * 24 not in finding.redacted for finding in findings)


def test_private_key_fingerprints_include_the_pem_body() -> None:
    first = "-----BEGIN PRIVATE KEY-----\n" + "MIIE" + "A" * 40 + "\n-----END PRIVATE KEY-----"  # promptrecon: allow
    second = "-----BEGIN PRIVATE KEY-----\n" + "MIIE" + "B" * 40 + "\n-----END PRIVATE KEY-----"  # promptrecon: allow

    first_finding = scan_content(first, builtin_rules(), "same.pem")[0]
    second_finding = scan_content(second, builtin_rules(), "same.pem")[0]
    repeated_finding = scan_content(first, builtin_rules(), "same.pem")[0]

    assert first_finding.rule_id == "private_key"
    assert first_finding.fingerprint != second_finding.fingerprint
    assert first_finding.fingerprint == repeated_finding.fingerprint
    assert "A" * 40 not in first_finding.redacted


@pytest.mark.parametrize(
    ("path", "text", "expected_rule"),
    [
        (".env", "SERVICE_API_KEY=" + "envValue_" + "12345678", "env_secret"),
        ("settings.yaml", "client_secret: " + "yamlValue_" + "12345678", "env_secret"),
        ("settings.json", '{"client_secret": "' + "jsonValue_" + "12345678" + '"}', "generic_secret"),
        ("settings.toml", 'password = "' + "tomlValue_" + "12345678" + '"', "generic_secret"),
    ],
)
def test_config_formats_detect_credentials(path: str, text: str, expected_rule: str) -> None:
    findings = scan_content(text, builtin_rules(), path)

    assert [finding.rule_id for finding in findings] == [expected_rule]


@pytest.mark.parametrize("key", ["API_KEY", "SERVICE_API_KEY", "DB_PASSWORD", "PRIVATE_TOKEN"])
@pytest.mark.parametrize("quote", ["", '"', "'"])
def test_env_credential_key_and_quote_combinations(key: str, quote: str) -> None:
    value = "SyntheticCredential_" + key.lower() + "_1234"
    text = f"{key}={quote}{value}{quote}"

    findings = scan_content(text, builtin_rules(), ".env")

    assert len(findings) == 1
    assert findings[0].rule_id == ("env_secret" if not quote else "generic_secret")
    assert findings[0].line == 1


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".env", 'export db_password="' + "ExportValue_12345678" + '"'),
        (".env", "Service_Api_Key=" + "EnvPlainValue_12345678"),
        ("settings.yaml", 'service-api-key: "' + "YamlQuoted_12345678" + '"'),
        ("settings.yaml", "app.db_password: " + "YamlPlain_12345678"),
        ("settings.json", '{"service_api_key": "' + "JsonValue_12345678" + '"}'),
        ("settings.toml", 'db_password = "' + "TomlValue_12345678" + '"'),
        ("settings.toml", 'app.db_password = "' + "DottedValue_12345678" + '"'),
        ("settings.py", 'Service_Api_Key = "' + "PythonValue_12345678" + '"'),
    ],
)
def test_prefixed_credentials_in_realistic_config_formats(path: str, text: str) -> None:
    findings = scan_content(text, builtin_rules(), path)

    assert len(findings) == 1
    assert findings[0].rule_id in {"env_secret", "generic_secret"}


def test_unannotated_lowercase_prefixed_python_assignment_is_detected() -> None:
    text = "raw_" + "secret = " + '"' + "sensitive-demo-value-42" + '"'

    findings = scan_content(text, builtin_rules(), "settings.py")

    assert [finding.rule_id for finding in findings] == ["generic_secret"]


def test_prefixed_credential_negatives_stay_filtered_when_quoted_or_unquoted() -> None:
    negatives = [
        ("SERVICE_NAME", "ordinary-service-value-12345"),
        ("DB_HOST", "database.internal.example"),
        ("TOKEN_TYPE", "BearerCredentialValue12345"),
        ("PASSWORD_HINT", "HelpfulDocumentationString1234"),
        ("notapassword", "LongCredentialValue123456"),
        ("DB_PASSWORD", "changeme"),
        ("PRIVATE_TOKEN", "your_api_key"),
        ("API_KEY", "<secret>"),
        ("SERVICE_API_KEY", "****"),
        ("DB_PASSWORD", "$DB_PASSWORD"),
        ("PRIVATE_TOKEN", "${PRIVATE_TOKEN}"),
        ("API_KEY", "https://example.invalid/path/to/key"),
        ("SERVICE_API_KEY", "/var/run/application/credential"),
        ("DB_PASSWORD", "true"),
        ("PRIVATE_TOKEN", "null"),
    ]
    text = "\n".join(
        f"{key}={quoted}{value}{quoted}"
        for key, value in negatives
        for quoted in ("", '"')
    )

    assert scan_content(text, builtin_rules(), ".env") == []


@pytest.mark.parametrize(
    ("path", "key", "quote", "value"),
    [
        (".env", "API_KEY", '"', "env's embedded credential"),
        ("settings.json", '"client_secret"', '"', "json's embedded credential"),
        ("settings.yaml", "client_secret", '"', "yaml's embedded credential"),
        ("settings.toml", "password", '"', "toml's embedded credential"),
        ("settings.py", "api_key", '"', "python's embedded credential"),
        (".env", "API_KEY", "'", 'env "embedded" credential'),
        ("settings.json", '"client_secret"', "'", 'json "embedded" credential'),
        ("settings.yaml", "client_secret", "'", 'yaml "embedded" credential'),
        ("settings.toml", "password", "'", 'toml "embedded" credential'),
        ("settings.py", "api_key", "'", 'python "embedded" credential'),
        (".env", "API_KEY", '"', r'escaped \" quote credential'),
        (".env", "API_KEY", "'", r"escaped \' quote credential"),
        ("settings.json", '"client_secret"', '"', r'json escaped \" quote credential'),
        ("settings.toml", "password", '"', "backslashes " + "\\" * 2 + " ending"),
        ("settings.yaml", "client_secret", "'", "backslashes " + "\\" * 4),
    ],
)
def test_generic_secret_preserves_full_quoted_values_with_quotes_and_escapes(
    path: str, key: str, quote: str, value: str,
) -> None:
    delimiter = ":" if path.endswith((".json", ".yaml")) else "="
    text = f"{key}{delimiter} {quote}{value}{quote}"

    matches = match_content(text, builtin_rules())
    findings = scan_content(text, builtin_rules(), path)

    assert len(matches) == 1
    assert matches[0].rule.id == "generic_secret"
    assert matches[0].rule.secret_group == 2
    assert _compile_rule(matches[0].rule.pattern).groups == 2
    assert matches[0].secret == value
    assert len(findings) == 1
    assert findings[0].fingerprint == fingerprint("generic_secret", path, value)
    assert findings[0].redacted == redact(value)
    assert f"len={len(value)}" in findings[0].redacted
    assert value not in findings[0].redacted


def test_generic_secret_does_not_bleed_across_fields_or_match_templates() -> None:
    text = "\n".join(
        [
            '{"api_key": "short", "description": "' + "ordinary-value-that-is-long" + '"}',
            '{"api_key": "' + "short" + "\\\\" + '", "description": "' + "another-long-ordinary-value" + '"}',
            'api_key = "' + "credential" + '" # trailing comment',
            'api_key = "' + "credential" + '" + suffix',
            "b'api_key = \"' + token_b + b'\"'",
            "password = \"${SECRET}\"",
            "password = \"/var/run/secret-file\"",
            "password = \"$SECRET\"",
            'password = "' + r'\"$SECRET\"' + '"',
        ]
    )

    findings = scan_content(text, builtin_rules(), "settings.py")

    assert [finding.line for finding in findings] == [3]


def test_generic_secret_unterminated_long_values_fail_quickly() -> None:
    import time

    long_plain = 'api_key = "' + "x" * 20_000
    long_escaped = 'api_key = "' + "\\\\" * 10_000
    started = time.perf_counter()

    assert scan_content(long_plain + "\n" + long_escaped, builtin_rules(), "settings.env") == []
    assert time.perf_counter() - started < 1.0


def test_compiled_rules_are_cached() -> None:
    pattern = r"cached-pattern-[A-Z]+"

    first = _compile_rule(pattern)
    second = _compile_rule(pattern)

    assert first is second


@pytest.mark.parametrize("backslash_count", range(5))
def test_generic_secret_detects_toml_literal_backslashes_with_toml_parser(
    backslash_count: int,
) -> None:
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10
        import tomli as tomllib

    value = "literal-value" + "\\" * backslash_count
    source_value = "'" + value + "'"
    assignment = "pass" + "word" + " = "
    documents = [
        (assignment + source_value + " # trailing comment", "password"),
        ("{ " + assignment + source_value + " }", "password"),
    ]

    for text, key in documents:
        parsed = tomllib.loads(text) if text.startswith("password") else tomllib.loads("entry = " + text)
        expected = parsed[key] if key in parsed else parsed["entry"][key]
        matches = match_content(text, builtin_rules())

        assert expected == value
        assert len(matches) == 1
        assert matches[0].rule.id == "generic_secret"
        assert matches[0].secret == expected


@pytest.mark.parametrize("punctuation", [",", ";", "#", ")", "]", "}"])
def test_generic_secret_keeps_escaped_single_quote_values_before_punctuation(
    punctuation: str,
) -> None:
    value = "credential" + "\\'" + punctuation + "more_secret"
    key = "api" + "_key"
    text = "connect(" + key + "='" + value + "', user='alice')"

    matches = match_content(text, builtin_rules())

    assert len(matches) == 1
    assert matches[0].rule.id == "generic_secret"
    assert matches[0].secret == value


@pytest.mark.parametrize(
    ("prefix", "backslash_count", "expected"),
    [
        ("123456", 1, False),
        ("12345", 2, False),
        ("1234", 3, False),
        ("123", 4, False),
        ("", 7, False),
        ("1234567", 1, True),
        ("123456", 2, True),
        ("12345", 3, True),
        ("1234", 4, True),
        ("", 8, True),
    ],
)
def test_generic_secret_uses_exact_character_length_with_trailing_backslashes(
    prefix: str, backslash_count: int, expected: bool,
) -> None:
    value = prefix + "\\" * backslash_count
    text = "password = '" + value + "'"

    matches = match_content(text, builtin_rules())

    assert bool(matches) is expected
    if expected:
        assert len(matches) == 1
        assert matches[0].secret == value


def test_generic_secret_regex_groups_and_field_boundaries() -> None:
    rule = next(rule for rule in builtin_rules() if rule.id == "generic_secret")
    expression = _compile_rule(rule.pattern)
    short_value = "brief" + "\\"
    ordinary_value = "ordinary-description-value"
    key = "api" + "_key"
    text = "{ " + key + " = '" + short_value + "', desc = '" + ordinary_value + "' }"

    assert expression.groups == 2
    assert rule.secret_group == 2
    assert match_content(text, builtin_rules()) == []

    unterminated_double_quote = key + ' = "' + "credential" + "\\"
    assert match_content(unterminated_double_quote, builtin_rules()) == []


def test_generic_secret_unterminated_and_escaped_quote_stress_is_linear() -> None:
    import time

    key = "api" + "_key"
    unterminated = key + ' = "' + "x" * 20_000
    unterminated_backslashes = key + " = '" + ("\\\\" * 10_000)
    repeated_escaped_quotes = key + " = '" + ("x\\'" * 5_000)
    repeated_escaped_commas = key + " = '" + ("\\'," * 5_000) + "'"
    started = time.perf_counter()

    assert match_content(unterminated, builtin_rules()) == []
    assert match_content(unterminated_backslashes, builtin_rules()) == []
    assert match_content(repeated_escaped_quotes, builtin_rules()) == []
    assert len(match_content(repeated_escaped_commas, builtin_rules())) == 1
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"' + "api" + '_key": "' + "secret" + '_value", "note": "don\'t fail"}', "secret" + "_value"),
        ("api" + '_key = "' + "secret" + "_value\" # it's a comment", "secret" + "_value"),
        ("pass" + "word = '" + "literal" + "-value' # don't share this", "literal" + "-value"),
        ("pass" + "word = '" + "literal" + "-value\\\\' # don't share this", "literal" + "-value\\\\"),
        ("api" + "_key = '" + "secret" + "_value', note = \"don't share\"", "secret" + "_value"),
    ],
)
def test_generic_secret_allows_trailing_apostrophes_on_same_line(
    text: str, expected: str,
) -> None:
    matches = match_content(text, builtin_rules())

    assert len(matches) == 1
    assert matches[0].rule.id == "generic_secret"
    assert matches[0].secret == expected


@pytest.mark.parametrize(
    ("text", "expected_rule", "expected_secret"),
    [
        ("api" + '_key = b"' + "bytes_secret_" + '1234"', "generic_secret", "bytes_secret_1234"),
        ("api" + "_key = b'" + "bytes_secret_" + "1234'", "generic_secret", "bytes_secret_1234"),
        ("api" + '_key = r"' + "raw_secret_" + '1234"', "generic_secret", "raw_secret_1234"),
        ("api" + '_key = rb"' + "raw_bytes_" + '1234"', "generic_secret", "raw_bytes_1234"),
        ("api" + '_key = u"' + "unicode_val_" + '1234"', "generic_secret", "unicode_val_1234"),
        ("pass" + 'word = """' + "triple_secret_" + '1234"""', "generic_secret", "triple_secret_1234"),
        ("pass" + "word = '''" + "triple_secret_" + "1234'''", "generic_secret", "triple_secret_1234"),
        ("db_" + "password: 'it''s_my_secret_" + "1234'", "generic_secret", "it''s_my_secret_1234"),
        ("pass" + "word = '" + "literal_val" + "\\' # don't share", "generic_secret", "literal_val\\"),
        (
            '{"cloudflare_' + 'api_token": "' + "cf_token_" + "a" * 32 + '"}',
            "cloudflare_api_token",
            "cf_token_" + "a" * 32,
        ),
        (
            "REDIS_URL=redis://:" + "supersecret" + "1234@redis.example.invalid:6379/0",
            "database_url",
            "redis:" + "//:" + "supersecret1234@",
        ),
        (
            "DB_URL=postgresql+psycopg2://admin:" + "supersecret" + "1234@db.example.invalid:5432/prod",
            "database_url",
            "postgresql+psycopg2:" + "//admin:" + "supersecret1234@",
        ),
        (
            "DB_URL=mysql+pymysql://admin:" + "supersecret" + "1234@db.example.invalid:3306/prod",
            "database_url",
            "mysql+pymysql:" + "//admin:" + "supersecret1234@",
        ),
        (
            "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nAAAA\n-----END PGP " + "PRIVATE KEY BLOCK-----",
            "private_key",
            "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nAAAA\n-----END PGP " + "PRIVATE KEY BLOCK-----",
        ),
    ],
)
def test_expanded_python_yaml_toml_and_provider_credential_formats(
    text: str, expected_rule: str, expected_secret: str,
) -> None:
    matches = match_content(text, builtin_rules())

    assert len(matches) == 1
    assert matches[0].rule.id == expected_rule
    assert matches[0].secret == expected_secret


def test_expanded_rules_keep_negative_boundaries_and_linear_stress() -> None:
    import time

    negatives = [
        "api" + '_key = f"Bearer {token}"',
        "pass" + 'word = """short"""',
        "api" + "_key = '', desc = 'another_long_ordinary'",
        "REDIS_URL=redis://redis.example.invalid:6379/0",
    ]
    for sample in negatives:
        assert match_content(sample, builtin_rules()) == []

    started = time.perf_counter()
    assert match_content("api" + '_key = """' + "x" * 20_000, builtin_rules()) == []
    assert match_content("api" + "_key: '" + "''a" * 5_000, builtin_rules()) == []
    assert len(match_content("api" + "_key: '" + "''a" * 5_000 + "'", builtin_rules())) == 1
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("pass" + "word: 'abcde'';longsecret'", "abcde'';longsecret"),
        ("pass" + "word: 'abcde'',longsecret'", "abcde'',longsecret"),
        ("pass" + "word: 'abcde''#longsecret'", "abcde''#longsecret"),
        ("pass" + "word: 'abcde''}longsecret'", "abcde''}longsecret"),
        ("pass" + "word: 'abcde'']longsecret'", "abcde'']longsecret"),
        ("pass" + "word: 'abcde'')longsecret'", "abcde'')longsecret"),
        ("pass" + "word: 'abcdefgh'''", "abcdefgh''"),
        ("pass" + "word: 'abcdefgh''' # don't share", "abcdefgh''"),
        ("pass" + "word: '123456'''", "123456''"),
        ("pass" + "word: '''abcdefgh'", "''abcdefgh"),
    ],
)
def test_generic_secret_preserves_yaml_doubled_apostrophes_before_punctuation_and_at_end(
    text: str, expected: str,
) -> None:
    matches = match_content(text, builtin_rules())
    findings = scan_content(text, builtin_rules(), "config.yaml")

    assert len(matches) == 1
    assert matches[0].rule.id == "generic_secret"
    assert matches[0].secret == expected
    assert len(findings) == 1
    assert findings[0].fingerprint == fingerprint("generic_secret", "config.yaml", expected)


@pytest.mark.parametrize(
    "text",
    [
        "pass" + "word: '12345'''",
        "pass" + "word = '''1234567'''",
        "pass" + "word = '''short'''",
        "pass" + "word = 'abcdefgh''",
        "pass" + "word: 'abcde'';longsecret' + suffix",
    ],
)
def test_generic_secret_rejects_short_triple_quotes_and_malformed_doubled_quotes(
    text: str,
) -> None:
    assert match_content(text, builtin_rules()) == []
