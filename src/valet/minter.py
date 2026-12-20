"""Short-lived token minter interface and GitHub App reference provider."""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime
from typing import Protocol

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from valet.config import MinterPolicy


class MinterError(Exception):
    """Raised when minting a short-lived credential fails."""


class Minter(Protocol):
    """Interface for short-lived token minters."""

    async def mint(self, base_secret: str) -> str: ...


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_rs256_jwt(app_id: str, private_key_pem: str, now: int | None = None) -> str:
    ts = int(time.time()) if now is None else now
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(
        json.dumps(
            {"iat": ts - 60, "exp": ts + 540, "iss": app_id},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")

    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise MinterError("GitHub App minter requires an RSA private key")
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(sig)}"


class GitHubAppMinter:
    """Reference minter that exchanges a GitHub App private key for installation tokens."""

    def __init__(
        self,
        *,
        app_id: str,
        installation_id: str,
        api_base_url: str = "https://api.github.com",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._app_id = app_id
        self._installation_id = installation_id
        self._api_base_url = api_base_url.rstrip("/")
        self._transport = transport
        self._cached_token: str | None = None
        self._expires_at_epoch: float = 0.0

    async def mint(self, base_secret: str) -> str:
        now = time.time()
        if self._cached_token is not None and now < (self._expires_at_epoch - 60.0):
            return self._cached_token

        jwt_token = _sign_rs256_jwt(self._app_id, base_secret, now=int(now))
        url = f"{self._api_base_url}/app/installations/{self._installation_id}/access_tokens"
        async with httpx.AsyncClient(transport=self._transport, timeout=15.0) as client:
            resp = await client.post(
                url,
                headers={
                    "Authorization": f"Bearer {jwt_token}",
                    "Accept": "application/vnd.github+json",
                },
            )
        if resp.status_code not in (200, 201):
            raise MinterError(f"GitHub App token mint failed with status {resp.status_code}")

        data = resp.json()
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise MinterError("GitHub App token response missing 'token'")

        expires_at = data.get("expires_at")
        if isinstance(expires_at, str):
            self._expires_at_epoch = datetime.fromisoformat(
                expires_at.replace("Z", "+00:00")
            ).timestamp()
        else:
            self._expires_at_epoch = now + 300.0
        self._cached_token = token
        return token


def build_minter(policy: MinterPolicy) -> Minter:
    """Construct a Minter instance from policy configuration."""
    if policy.type == "github_app":
        return GitHubAppMinter(
            app_id=policy.app_id,
            installation_id=policy.installation_id,
        )
    raise MinterError(f"unsupported minter type: {policy.type}")
