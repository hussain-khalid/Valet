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


def _b64_aligned_cores(secret: str) -> list[tuple[str, bool, bool]]:
    """Return secret-only base64 substrings with their neighbour-overlap flags.

    Each entry is ``(core, trim_before, trim_after)``.  For byte-offset *r* in
    ``0, 1, 2`` within a 3-byte base64 block, the secret occupies bits
    ``[8*r, 8*(r+L))``.  Only the full 6-bit characters entirely inside that
    range are determined solely by the secret; a character on either side can
    still contain secret bits mixed with surrounding bytes, so matching must
    consume it as well.
    """
    if not secret:
        return []

    raw_bytes = secret.encode("utf-8")
    length = len(raw_bytes)
    entries: list[tuple[str, bool, bool]] = []
    seen: set[str] = set()
    for offset in (0, 1, 2):
        bit_start = 8 * offset
        bit_end = 8 * (offset + length)
        char_start = (bit_start + 5) // 6
        char_end = bit_end // 6
        if char_end <= char_start:
            continue
        encoded = base64.b64encode((b"\x00" * offset) + raw_bytes).decode("ascii")
        core_std = encoded[char_start:char_end]
        trim_before = (bit_start % 6) != 0
        trim_after = (bit_end % 6) != 0
        for core in (core_std, core_std.replace("+", "-").replace("/", "_")):
            if core and core not in seen:
                seen.add(core)
                entries.append((core, trim_before, trim_after))
    return entries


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
        # pattern text -> (alias, trim_before, trim_after)
        variant_info: dict[str, tuple[str, bool, bool]] = {}
        for alias, secret in secret_map.items():
            for variant in _generate_variants(secret):
                variant_info.setdefault(variant, (alias, False, False))
            for core, trim_before, trim_after in _b64_aligned_cores(secret):
                existing = variant_info.get(core)
                if existing is None:
                    variant_info[core] = (alias, trim_before, trim_after)
                else:
                    variant_info[core] = (
                        existing[0],
                        existing[1] or trim_before,
                        existing[2] or trim_after,
                    )

        self._variant_to_alias: dict[str, str] = {
            text: info[0] for text, info in variant_info.items()
        }

        if variant_info:
            # Longest match first so prefixed variants (e.g. "Bearer <secret>") win.
            # Aligned base64 cores may consume one neighbouring base64 char on
            # either side that still carries part of the secret's bits.
            entries: list[tuple[str, str, int]] = []
            for text, (alias, trim_before, trim_after) in variant_info.items():
                # In a valid base64 encoding these neighbouring characters are
                # present whenever the adjacent 6-bit group overlaps the secret.
                before = "[A-Za-z0-9+/_-]" if trim_before else ""
                after = "[A-Za-z0-9+/_-]" if trim_after else ""
                pattern = before + re.escape(text) + after
                max_len = len(text) + int(trim_before) + int(trim_after)
                entries.append((pattern, alias, max_len))
            entries.sort(key=lambda item: (item[2], len(item[0])), reverse=True)
            self._primary_re: re.Pattern[str] | None = re.compile(
                "|".join(f"({pattern})" for pattern, _alias, _max_len in entries)
            )
            self._entries = entries
            self._max_variant_len = max(item[2] for item in entries)
        else:
            self._primary_re = None
            self._entries = []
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
                lambda m: f"[REDACTED:{self._entries[m.lastindex - 1][1]}]",  # type: ignore[operator]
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
