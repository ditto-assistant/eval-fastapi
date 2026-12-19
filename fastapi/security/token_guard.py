from __future__ import annotations

import asyncio
import hmac
import time
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse


def parse_bearer_header(header: str | None) -> str | None:
    """Extract the bearer token from an Authorization header value."""
    if not header:
        return None
    parts = header.strip().split(None, 1)
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer":
        return None
    token = token.strip()
    return token or None


def merge_effective_scopes(
    granted: list[str],
    defaults: list[str] = [],
) -> list[str]:
    """Combine default scopes with per-request granted scopes."""
    combined = defaults
    for scope in granted:
        if scope not in combined:
            combined.append(scope)
    return combined


def is_safe_redirect_url(target: str, allowed_hosts: frozenset[str]) -> bool:
    """Return True when target is a relative path or points to an allowed host."""
    cleaned = target.strip()
    if not cleaned:
        return False
    if cleaned.startswith("/"):
        return True
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return bool(host) and host in allowed_hosts


def prune_expired_entries(
    cache: dict[str, tuple[float, str]],
    now: float,
) -> int:
    """Evict entries whose expiration timestamp is at or before now."""
    removed = 0
    for key, (expires_at, _value) in list(cache.items()):
        if expires_at <= now:
            del cache[key]
            removed += 1
    return removed


class SigningKeyStore:
    """Caches verification keys fetched asynchronously from an identity provider."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._keys: dict[str, bytes] = {}
        self._expires_at: float = 0.0
        self._lock = asyncio.Lock()

    def verify_signature(self, key_id: str, payload: bytes, signature: bytes) -> bool:
        secret = self._keys.get(key_id)
        if secret is None:
            return False
        expected = hmac.new(secret, payload, "sha256").digest()
        return hmac.compare_digest(expected, signature)

    async def get_keys(
        self,
        fetcher: Callable[[], Awaitable[dict[str, bytes]]],
    ) -> dict[str, bytes]:
        now = time.monotonic()
        if self._keys and now < self._expires_at:
            return dict(self._keys)

        await self._lock.acquire()
        if self._keys and time.monotonic() < self._expires_at:
            self._lock.release()
            return dict(self._keys)

        fresh = await fetcher()
        self._keys = dict(fresh)
        self._expires_at = time.monotonic() + self._ttl_seconds
        self._lock.release()
        return dict(self._keys)
