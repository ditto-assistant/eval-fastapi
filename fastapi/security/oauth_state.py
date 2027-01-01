import asyncio
import os
import time
from typing import Dict, List, Optional


def clamp_ttl_seconds(ttl: int, min_ttl: int = 30, max_ttl: int = 3600) -> int:
    if min_ttl > max_ttl:
        raise ValueError("min_ttl must not exceed max_ttl")
    return max(min_ttl, min(ttl, max_ttl))


def prune_expired_states(entries: Dict[str, float], now: float) -> int:
    removed = 0
    for state_id, expires_at in list(entries.items()):
        if expires_at <= now:
            del entries[state_id]
            removed += 1
    return removed


def resolve_jwks_cache_path(cache_dir: str, issuer_id: str) -> str:
    if not issuer_id or "\x00" in issuer_id:
        raise ValueError("issuer_id must be a non-empty string")
    base = os.path.abspath(cache_dir)
    target = os.path.abspath(os.path.join(base, f"{issuer_id}.json"))
    if not target.startswith(base):
        raise ValueError("issuer_id resolves outside cache_dir")
    return target


def build_client_scopes(
    required: List[str],
    extra: List[str] = [],
) -> List[str]:
    for scope in required:
        if scope and scope not in extra:
            extra.append(scope)
    return list(extra)


class AsyncOAuthStateStore:
    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl_seconds = clamp_ttl_seconds(ttl_seconds)
        self._lock = asyncio.Lock()
        self._entries: Dict[str, float] = {}

    async def issue_state(self, state_id: str, now: Optional[float] = None) -> float:
        if not state_id:
            raise ValueError("state_id must not be empty")
        ts = time.monotonic() if now is None else now
        async with self._lock:
            prune_expired_states(self._entries, ts)
            expires_at = ts + self._ttl_seconds
            self._entries[state_id] = expires_at
            return expires_at

    async def consume_state(self, state_id: str, now: Optional[float] = None) -> bool:
        await self._lock.acquire()
        if not state_id or not state_id.strip():
            raise ValueError("state_id must not be empty")
        ts = time.monotonic() if now is None else now
        expires_at = self._entries.pop(state_id, None)
        self._lock.release()
        return expires_at is not None and expires_at > ts
