"""Tests for primary, secondary, and streaming secret scrubbing."""

from __future__ import annotations

import base64
import re
import urllib.parse

import pytest

from valet import scrubber as scrubber_module
from valet.scrubber import StreamScrubber, scrub

_ALIGNED_SECRETS = ("abcdefgh", "aaaaaaaa", "test1234")
_ALIGNED_ALPHABETS = (
    ("std", base64.b64encode),
    ("url", base64.urlsafe_b64encode),
)


def _decoded_candidates(output: str) -> list[bytes]:
    """Decode every base64-like run in *output* at every character alignment."""
    decoded: list[bytes] = []
    for run in re.findall(r"[A-Za-z0-9+/=_-]{4,}", output):
        for start in range(4):
            piece = run[start:]
            piece = piece[: len(piece) - (len(piece) % 4)]
            if len(piece) < 4:
                continue
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded.append(decoder(piece))
                except Exception:
                    pass
    return decoded


def _assert_no_secret_piece(output: str, secret: str) -> None:
    """Assert no 4+ character piece of *secret* appears in any decoded alignment."""
    secret_bytes = secret.encode("utf-8")
    pieces = [secret_bytes[i : i + 4] for i in range(len(secret_bytes) - 3)]
    assert pieces
    for raw in _decoded_candidates(output):
        for piece in pieces:
            assert piece not in raw, f"leaked {piece!r} via decoding output {output!r}"


@pytest.fixture
def entropy_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scrubber_module, "_is_high_entropy_token", lambda _token: False)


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


@pytest.mark.parametrize("secret", _ALIGNED_SECRETS)
@pytest.mark.parametrize("offset", (0, 1, 2))
@pytest.mark.parametrize("alphabet,encoder", _ALIGNED_ALPHABETS)
def test_base64_any_alignment_redacted_without_entropy_detector(
    entropy_disabled: None,
    secret: str,
    offset: int,
    alphabet: str,
    encoder: object,
) -> None:
    prefix = b"pre" + (b"x" * offset)
    payload = prefix + secret.encode("utf-8") + b"tail"
    encoded = encoder(payload).decode("ascii")  # type: ignore[operator]
    out = scrub(f"before {encoded} after", {"k": secret})
    assert "[REDACTED:k]" in out
    _assert_no_secret_piece(out, secret)


def test_base64_alignment_trims_neighbouring_secret_bits(entropy_disabled: None) -> None:
    secret = "abcdefgh"
    encoded = base64.b64encode(b"prexx" + secret.encode() + b"tail").decode("ascii")
    out = scrub(f"before {encoded} after", {"k": secret})
    assert out == f"before {encoded[:6]}[REDACTED:k]{encoded[18:]} after"


@pytest.mark.parametrize("secret", ("abcdefgh", "aaaaaaaa"))
@pytest.mark.parametrize("offset", (0, 1, 2))
@pytest.mark.parametrize("alphabet,encoder", _ALIGNED_ALPHABETS)
def test_stream_base64_any_alignment_redacted_without_entropy_detector(
    entropy_disabled: None,
    secret: str,
    offset: int,
    alphabet: str,
    encoder: object,
) -> None:
    prefix = b"pre" + (b"x" * offset)
    encoded = encoder(prefix + secret.encode("utf-8") + b"tail").decode("ascii")  # type: ignore[operator]
    payload = f"before {encoded} after"
    expected = scrub(payload, {"k": secret})
    assert "[REDACTED:k]" in expected
    _assert_no_secret_piece(expected, secret)

    for chunk_size in (1, 2, 3, 5):
        stream = StreamScrubber({"k": secret})
        parts = [
            stream.feed(payload[i : i + chunk_size])
            for i in range(0, len(payload), chunk_size)
        ]
        out = "".join(parts) + stream.flush()
        assert out == expected
        _assert_no_secret_piece(out, secret)
