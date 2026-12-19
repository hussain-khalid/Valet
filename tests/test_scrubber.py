"""Tests for primary, secondary, and streaming secret scrubbing."""

from __future__ import annotations

import base64
import urllib.parse

from valet.scrubber import StreamScrubber, scrub


def test_primary_exact_and_alias_redaction() -> None:
    secret = "fake-secret-value-12345"
    assert scrub(f"key={secret}", {"stripe": secret}) == "key=[REDACTED:stripe]"
    assert scrub(f"key={secret}", [secret]) == "key=[REDACTED:secret]"


def test_primary_all_variant_encodings() -> None:
    secret = "FAKE_key+with/special=chars&99"
    secrets = {"myapi": secret}

    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    b64_nopad = b64.rstrip("=")
    b64_url = base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii")
    url_enc = urllib.parse.quote(secret, safe="")
    url_plus = urllib.parse.quote_plus(secret)
    rev = secret[::-1]
    hex_low = secret.encode("utf-8").hex()
    hex_up = hex_low.upper()

    variants = [
        secret,
        f"Bearer {secret}",
        f"token {secret}",
        f"Basic {secret}",
        b64,
        b64_nopad,
        b64_url,
        url_enc,
        url_plus,
        rev,
        hex_low,
        hex_up,
    ]

    for variant in variants:
        out = scrub(f"leaked: {variant}!", secrets)
        assert out == "leaked: [REDACTED:myapi]!", f"failed to scrub variant: {variant}"


def test_secondary_patterns() -> None:
    samples = [
        "aws=AKIAIOSFODNN7EXAMPLE",
        "gh=ghp_FAKE1234567890abcdef1234567890",
        "gh_pat=github_pat_1234567890_abcdefghijklmnop",
        "stripe=sk_test_FAKE1234567890abcdef",
        "slack=xoxb-1234567890-1234567890-abcdef123456",
        "auth=Bearer unknown_token_value_1234567890",
    ]
    for line in samples:
        out = scrub(line, {})
        assert "[REDACTED:suspected]" in out, f"failed to scrub pattern: {line}"


def test_secondary_entropy_catches_random_token() -> None:
    high_entropy = "x9Kp2mQ7vR4nL8wZ1jF6cT3bY5hN0dS4a"
    out = scrub(f"token={high_entropy}", {})
    assert out == "token=[REDACTED:suspected]"


def test_false_positive_sanity_on_normal_code_and_uuids() -> None:
    normal_text = """
    request_id = "550e8400-e29b-41d4-a716-446655440000"
    trace_uuid = "123e4567-e89b-12d3-a456-426614174000"
    def calculate_monthly_revenue_summary(customer_account_identifier):
        endpoint_url = "https://api.example.com/v1/customers/invoices/summary"
        middleware = AuthenticationMiddlewareConfiguration()
        return middleware.process_request(customer_account_identifier, endpoint_url)
    """
    assert scrub(normal_text, {}) == normal_text


def test_stream_scrubber_split_across_two_and_three_chunks() -> None:
    secret = "sk_test_FAKE_split_secret_987654"
    secrets = {"stripe": secret}

    # Split across 2 chunks
    ss2 = StreamScrubber(secrets)
    payload = f"prefix {secret} suffix"
    mid = payload.index(secret) + len(secret) // 2
    out2 = ss2.feed(payload[:mid]) + ss2.feed(payload[mid:]) + ss2.flush()
    assert out2 == "prefix [REDACTED:stripe] suffix"

    # Split across 3 chunks
    ss3 = StreamScrubber(secrets)
    s_start = payload.index(secret)
    c1 = payload[: s_start + 5]
    c2 = payload[s_start + 5 : s_start + 15]
    c3 = payload[s_start + 15 :]
    out3 = ss3.feed(c1) + ss3.feed(c2) + ss3.feed(c3) + ss3.flush()
    assert out3 == "prefix [REDACTED:stripe] suffix"


def test_stream_scrubber_encoded_variant_split_across_three_chunks() -> None:
    secret = "super-secret-token-xyz"
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    ss = StreamScrubber({"api": secret})

    p1 = f"data: {b64[:6]}"
    p2 = b64[6:16]
    p3 = f"{b64[16:]} end"
    out = ss.feed(p1) + ss.feed(p2) + ss.feed(p3) + ss.flush()
    assert out == "data: [REDACTED:api] end"
