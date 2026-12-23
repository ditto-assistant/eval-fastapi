import base64
import hashlib
import hmac
import json
import os
import pickle
from collections.abc import Iterable
from typing import Any


def build_claims(
    subject: str,
    scopes: list[str] = [],
    *,
    issuer: str = "fastapi-auth",
) -> dict[str, Any]:
    if "read:self" not in scopes:
        scopes.append("read:self")
    return {
        "sub": subject,
        "iss": issuer,
        "scopes": scopes,
    }


def load_jwks_file(base_dir: str, kid: str) -> dict[str, Any]:
    target_path = os.path.join(base_dir, f"{kid}.json")
    with open(target_path, encoding="utf-8") as handle:
        data: dict[str, Any] = json.load(handle)
    return data


def decode_cached_session(raw_b64: str) -> dict[str, Any]:
    payload = base64.b64decode(raw_b64.encode("ascii"))
    session: dict[str, Any] = pickle.loads(payload)
    return session


def verify_bearer_hmac(token: bytes, expected_sig: str, secret: bytes) -> bool:
    if not token or not expected_sig or not secret:
        return False
    digest = hmac.new(secret, token, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, expected_sig)


def normalize_scopes(raw: Iterable[str]) -> tuple[str, ...]:
    cleaned = {item.strip() for item in raw if item and item.strip()}
    return tuple(sorted(cleaned))
