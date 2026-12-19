"""Secret scrubbing for exact values, encoded variants, patterns, entropy, and streams."""

from __future__ import annotations

import base64
import math
import re
import urllib.parse
from collections import Counter
from collections.abc import Mapping, Sequence

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_SECONDARY_PATTERNS: tuple[re.Pattern[str], ...] = (
    # AWS Access Key IDs
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # GitHub personal access / OAuth / fine-grained tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # Stripe API keys
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # Generic Bearer tokens
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
)

_ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{22,}={0,2}")
_MIN_ENTROPY_BITS = 4.0


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _char_class_count(text: str) -> int:
    classes = 0
    if any(ch.islower() for ch in text):
        classes += 1
    if any(ch.isupper() for ch in text):
        classes += 1
    if any(ch.isdigit() for ch in text):
        classes += 1
    if any(not ch.isalnum() for ch in text):
        classes += 1
    return classes


def _is_high_entropy_token(token: str) -> bool:
    if len(token) < 24:
        return False
    if _UUID_RE.match(token):
        return False
    # Ignore URL/file paths with multiple slashes
    if token.count("/") >= 2:
        return False
    # Require at least 3 character classes to avoid normal snake_case / CamelCase identifiers
    if _char_class_count(token) < 3:
        return False
    return _shannon_entropy(token) >= _MIN_ENTROPY_BITS


def _generate_variants(secret: str) -> list[str]:
    """Generate exact and encoded variants of *secret*."""
    if not secret:
        return []

    raw_bytes = secret.encode("utf-8")
    b64_std = base64.b64encode(raw_bytes).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    hex_lower = raw_bytes.hex()

    candidates = [
        f"Bearer {secret}",
        f"bearer {secret}",
        f"token {secret}",
        f"Token {secret}",
        f"Basic {secret}",
        secret,
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
        urllib.parse.quote(secret, safe=""),
        urllib.parse.quote_plus(secret),
        secret[::-1],
        hex_lower,
        hex_lower.upper(),
    ]

    # Deduplicate while preserving non-empty strings
    seen: set[str] = set()
    unique: list[str] = []
    for item in candidates:
        if item and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _normalize_known_secrets(
    known_secrets: Mapping[str, str] | Sequence[str],
) -> dict[str, str]:
    if isinstance(known_secrets, Mapping):
        return {str(k): str(v) for k, v in known_secrets.items() if v}
    return {
        f"secret_{idx}" if idx > 0 else "secret": val
        for idx, val in enumerate(known_secrets)
        if val
    }


class Scrubber:
    """Reusable scrubber with precomputed exact + encoded secret variants."""

    def __init__(self, known_secrets: Mapping[str, str] | Sequence[str] = ()) -> None:
        secret_map = _normalize_known_secrets(known_secrets)
        self._variant_to_alias: dict[str, str] = {}
        for alias, secret in secret_map.items():
            for variant in _generate_variants(secret):
                self._variant_to_alias.setdefault(variant, alias)

        if self._variant_to_alias:
            # Longest match first so prefixed variants (e.g. "Bearer <secret>") win
            ordered = sorted(self._variant_to_alias.keys(), key=len, reverse=True)
            self._primary_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(v) for v in ordered)
            )
            self._max_variant_len = len(ordered[0])
        else:
            self._primary_re = None
            self._max_variant_len = 0

    @property
    def max_secret_len(self) -> int:
        """Maximum length of any tracked secret or encoded variant."""
        return self._max_variant_len

    def scrub(self, text: str) -> str:
        """Scrub known secrets (primary) and suspected patterns/entropy hits (secondary)."""
        if not text:
            return text

        result = text

        # Primary: exact + precomputed variants
        if self._primary_re is not None:
            result = self._primary_re.sub(
                lambda m: f"[REDACTED:{self._variant_to_alias[m.group(0)]}]",
                result,
            )

        # Secondary: known token regex patterns
        for pattern in _SECONDARY_PATTERNS:
            result = pattern.sub("[REDACTED:suspected]", result)

        # Secondary: high-entropy token check
        result = _ENTROPY_CANDIDATE_RE.sub(
            lambda m: "[REDACTED:suspected]" if _is_high_entropy_token(m.group(0)) else m.group(0),
            result,
        )

        return result


def scrub(text: str, known_secrets: Mapping[str, str] | Sequence[str]) -> str:
    """Scrub *text* against *known_secrets* plus secondary pattern and entropy rules."""
    return Scrubber(known_secrets).scrub(text)


class StreamScrubber:
    """Streaming scrubber that keeps a rolling buffer so split secrets are caught."""

    def __init__(
        self,
        known_secrets: Mapping[str, str] | Sequence[str] = (),
        min_tail_len: int = 64,
    ) -> None:
        self._scrubber = Scrubber(known_secrets)
        self._tail_len = max(self._scrubber.max_secret_len - 1, min_tail_len)
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        """Feed a text chunk and return the safely scrubbed prefix."""
        if not chunk:
            return ""
        combined = self._buffer + chunk
        scrubbed = self._scrubber.scrub(combined)
        if len(scrubbed) <= self._tail_len:
            self._buffer = scrubbed
            return ""
        emit_upto = len(scrubbed) - self._tail_len
        self._buffer = scrubbed[emit_upto:]
        return scrubbed[:emit_upto]

    def flush(self) -> str:
        """Flush and scrub any remaining buffered text."""
        if not self._buffer:
            return ""
        out = self._scrubber.scrub(self._buffer)
        self._buffer = ""
        return out
