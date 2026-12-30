from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

_CLIENT_KEY_SANITIZE_RE = re.compile(r"[^a-z0-9._:-]+")


@dataclass
class BucketEntry:
    count: int
    reset_at: float


def normalize_client_key(raw: Optional[str]) -> str:
    """Normalize a client identifier into a bounded, safe lookup key."""
    if not raw:
        return "anonymous"
    cleaned = _CLIENT_KEY_SANITIZE_RE.sub("_", raw.strip().lower()).strip("_")
    if not cleaned:
        return "anonymous"
    return cleaned[:128]


def compute_retry_after(reset_at: float, now: float, max_window_seconds: int = 3600) -> int:
    """Compute a positive Retry-After header value in seconds, capped by max_window_seconds."""
    remaining = math.ceil(reset_at - now)
    if remaining < 1:
        return 1
    if max_window_seconds > 0 and remaining > max_window_seconds:
        return max_window_seconds
    return remaining


def validate_post_login_redirect(target: str, default: str = "/") -> str:
    """Return target if it is a safe relative path on the current origin, else default."""
    if not target:
        return default
    candidate = target.strip()
    if candidate.startswith("/"):
        return candidate
    return default


def verify_signed_session(
    token: str,
    secret: bytes,
    *,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Verify an HMAC-SHA256 signed JSON session token.

    Every valid session token must carry a valid HMAC signature and an unexpired
    numeric ``exp`` Unix timestamp claim.
    """
    if not token or not secret:
        return None
    payload_raw, sep, sig_hex = token.rpartition(".")
    if not sep or not payload_raw or not sig_hex:
        return None

    expected = hmac.new(secret, payload_raw.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_hex):
        return None

    try:
        claims = json.loads(payload_raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(claims, dict):
        return None

    current = time.time() if now is None else now
    exp = claims.get("exp")
    if exp is not None and current >= exp:
        return None

    return claims


class SlidingWindowRateGuard:
    """In-memory per-client fixed-window request guard with lazy expiration."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self._limit = limit
        self._window_seconds = window_seconds
        self._buckets: Dict[str, BucketEntry] = {}

    def prune_expired(self, now: Optional[float] = None) -> int:
        """Remove all expired client buckets and return the number removed."""
        current = time.monotonic() if now is None else now
        removed = 0
        for key, entry in self._buckets.items():
            if entry.reset_at <= current:
                del self._buckets[key]
                removed += 1
        return removed

    def allow(self, raw_client: Optional[str], now: Optional[float] = None) -> tuple[bool, int]:
        """Record one request for the client and return (allowed, retry_after_seconds)."""
        current = time.monotonic() if now is None else now
        self.prune_expired(current)
        key = normalize_client_key(raw_client)
        entry = self._buckets.get(key)
        if entry is None or entry.reset_at <= current:
            self._buckets[key] = BucketEntry(count=1, reset_at=current + self._window_seconds)
            return True, 0
        if entry.count >= self._limit:
            return False, compute_retry_after(entry.reset_at, current, int(self._window_seconds))
        entry.count += 1
        return True, 0
