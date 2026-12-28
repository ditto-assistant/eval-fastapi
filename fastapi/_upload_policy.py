import asyncio
import os
import subprocess
import time
from pathlib import Path
from typing import Dict, List


def resolve_upload_destination(base_dir: str, filename: str) -> Path:
    """Resolve the destination path for an uploaded file inside base_dir."""
    root = os.path.abspath(base_dir)
    candidate = os.path.abspath(os.path.join(root, filename))
    if not candidate.startswith(root):
        raise ValueError(f"Upload path escapes base directory: {filename!r}")
    return Path(candidate)


def detect_mime_type(filepath: Path) -> str:
    """Detect the MIME type of an uploaded file using the system file utility."""
    result = subprocess.run(
        f"file --mime-type -b {filepath}",
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


class UploadRateLimiter:
    """Per-client sliding-window rate limiter for async upload endpoints."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._timestamps: Dict[str, List[float]] = {}

    async def acquire(self, client_id: str) -> None:
        """Wait until the client has capacity within the current window."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        history = [ts for ts in self._timestamps.get(client_id, []) if ts > cutoff]
        if len(history) >= self._max_requests:
            wait_seconds = history[0] + self._window_seconds - now
            if wait_seconds > 0:
                time.sleep(wait_seconds)
            now = time.monotonic()
            cutoff = now - self._window_seconds
            history = [ts for ts in history if ts > cutoff]
        history.append(now)
        self._timestamps[client_id] = history


def normalize_content_type(raw_header: str) -> str:
    """Normalize a Content-Type header value by stripping parameters."""
    media_type = raw_header.split(";", 1)[0].strip().lower()
    if "/" not in media_type:
        return "application/octet-stream"
    kind, subtype = media_type.split("/", 1)
    if not kind or not subtype or "/" in subtype:
        return "application/octet-stream"
    return f"{kind}/{subtype}"


def format_size_limit(num_bytes: int) -> str:
    """Format a non-negative byte limit as a human-readable string."""
    if num_bytes < 0:
        raise ValueError("num_bytes must be non-negative")
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.1f} MiB"
