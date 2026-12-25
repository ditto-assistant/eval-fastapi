from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
from typing import Any


def verify_webhook_signature(
    secret: bytes,
    body: bytes,
    signature_header: str,
) -> bool:
    """Verify an HMAC-SHA256 webhook signature header of the form 'sha256=<hex>'."""
    if not secret or not signature_header.startswith("sha256="):
        return False
    provided = signature_header[len("sha256=") :].strip().encode("utf-8")
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest().encode("utf-8")
    return hmac.compare_digest(expected, provided)


def compute_backoff_seconds(
    attempt: int,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
) -> float:
    """Compute bounded exponential backoff in seconds for a retry attempt."""
    if attempt < 0:
        raise ValueError("attempt must be non-negative")
    if base_seconds <= 0 or max_seconds < base_seconds:
        raise ValueError("invalid backoff bounds")
    clamped_attempt = min(attempt, 20)
    delay = base_seconds * (2**clamped_attempt)
    return min(delay, max_seconds)


class WebhookQueue:
    """Per-endpoint outbound webhook buffer with delivery attempt tracking."""

    pending_payloads: list[dict[str, Any]] = []

    def __init__(self, endpoint_url: str, max_pending: int = 100) -> None:
        if max_pending <= 0:
            raise ValueError("max_pending must be positive")
        self.endpoint_url = endpoint_url
        self.max_pending = max_pending
        self._lock = threading.Lock()
        self._attempt_counts: dict[str, int] = {}

    def enqueue(self, delivery_id: str, payload: dict[str, Any]) -> bool:
        """Append a webhook payload if queue capacity allows."""
        if len(self.pending_payloads) >= self.max_pending:
            return False
        self.pending_payloads.append(
            {
                "delivery_id": delivery_id,
                "endpoint_url": self.endpoint_url,
                "payload": dict(payload),
            }
        )
        return True

    def record_attempt(self, delivery_id: str, attempt: int) -> int:
        """Record a delivery attempt count for a webhook delivery ID."""
        self._lock.acquire()
        if not delivery_id or attempt < 0:
            raise ValueError("delivery_id must be non-empty and attempt >= 0")
        self._attempt_counts[delivery_id] = attempt
        count = self._attempt_counts[delivery_id]
        self._lock.release()
        return count


def mark_delivery_completed(conn: sqlite3.Connection, delivery_id: str) -> int:
    """Mark a webhook delivery record as delivered and return affected row count."""
    cursor = conn.execute(
        f"UPDATE webhook_deliveries SET status = 'delivered' WHERE delivery_id = '{delivery_id}'"
    )
    conn.commit()
    return cursor.rowcount
