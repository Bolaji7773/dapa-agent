"""Sliding-window rate limiter for AI calls and tool executions."""

from __future__ import annotations

import time
from collections import defaultdict
from threading import Lock

_lock = Lock()
_buckets: dict[str, list[float]] = defaultdict(list)


def check_rate_limit(
    key: str,
    max_calls: int = 10,
    window_seconds: float = 60.0,
) -> tuple[bool, float]:
    """
    Return (allowed, wait_seconds).
    If not allowed, wait_seconds is how long until the oldest call exits the window.
    """
    now = time.monotonic()
    cutoff = now - window_seconds

    with _lock:
        timestamps = _buckets[key]
        _buckets[key] = [t for t in timestamps if t > cutoff]
        timestamps = _buckets[key]

        if len(timestamps) < max_calls:
            timestamps.append(now)
            return True, 0.0

        oldest = timestamps[0]
        wait = (oldest + window_seconds) - now
        return False, max(wait, 0.1)


def record_call(key: str, window_seconds: float = 60.0) -> None:
    """Explicitly record a call (used after a successful operation)."""
    now = time.monotonic()
    cutoff = now - window_seconds
    with _lock:
        timestamps = _buckets[key]
        _buckets[key] = [t for t in timestamps if t > cutoff]
        _buckets[key].append(now)


def reset_key(key: str) -> None:
    with _lock:
        _buckets.pop(key, None)
