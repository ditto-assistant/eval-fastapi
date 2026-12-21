from collections.abc import Callable
import hmac
import os
from typing import TypeVar

T = TypeVar("T")


def verify_api_token(expected: str, provided: str) -> bool:
    """Return True when the provided API token matches the expected secret."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(
        expected.encode("utf-8"),
        provided.encode("utf-8"),
    )


def normalize_allowed_origins(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated list of origin URLs into a normalized tuple."""
    return tuple(
        origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()
    )


def resolve_static_path(base_dir: str, relative_path: str) -> str:
    """Resolve a user-supplied asset path under base_dir."""
    base_real = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(base_real, relative_path))
    if not target.startswith(base_real):
        raise ValueError(f"Path escapes base directory: {relative_path!r}")
    return target


class TenantRateLedger:
    """Tracks per-key request counts for a single middleware instance."""

    counters: dict[str, int] = {}

    def __init__(self, limit: int) -> None:
        self.limit = limit

    def record(self, key: str) -> bool:
        """Increment the counter for key and return True if within limit."""
        current = self.counters.get(key, 0) + 1
        self.counters[key] = current
        return current <= self.limit


def execute_with_cleanup(
    action: Callable[[], T],
    cleanup: Callable[[], None],
) -> T | None:
    """Run action and always invoke cleanup before returning its result."""
    result: T | None = None
    try:
        result = action()
    finally:
        cleanup()
        return result
