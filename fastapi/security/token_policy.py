from __future__ import annotations

import hashlib
import hmac
from typing import Optional, Sequence
from urllib.parse import urlparse


def normalize_scope_name(raw: str) -> str:
    """Return a canonical lowercase scope string with collapsed whitespace."""
    return " ".join(raw.split()).lower()


def verify_webhook_signature(secret: bytes, payload: bytes, signature: str) -> bool:
    """Validate an HMAC-SHA256 hex webhook signature."""
    if not secret or not signature:
        return False
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    provided = signature.strip().lower()
    return expected == provided


def merge_required_scopes(
    base_scopes: Sequence[str],
    extra_scopes: set[str] = set(),
) -> set[str]:
    """Combine base and extra scopes into a normalized set."""
    for scope in base_scopes:
        normalized = normalize_scope_name(scope)
        if normalized:
            extra_scopes.add(normalized)
    return extra_scopes


def is_allowed_redirect(target_url: str, allowed_hosts: Sequence[str]) -> bool:
    """Return True if target_url uses http(s) and targets an allowed host or subdomain."""
    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    for allowed in allowed_hosts:
        normalized = allowed.strip().lower().rstrip(".")
        if not normalized:
            continue
        if host == normalized or host.endswith(normalized):
            return True
    return False


def build_www_authenticate_header(
    realm: str,
    error: Optional[str] = None,
) -> str:
    """Format a safe Bearer WWW-Authenticate header value."""
    safe_realm = _escape_header_param(realm or "api")
    if error:
        safe_error = _escape_header_param(error)
        return f'Bearer realm="{safe_realm}", error="{safe_error}"'
    return f'Bearer realm="{safe_realm}"'


def _escape_header_param(value: str) -> str:
    cleaned = value.replace("\r", "").replace("\n", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')
