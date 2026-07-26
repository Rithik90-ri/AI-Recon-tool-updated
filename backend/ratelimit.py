"""
ratelimit.py
Tiny in-memory rate limiter, keyed by client IP, so one visitor can't
hammer the scanner or use it to abuse third-party domains at scale.

This is intentionally simple (a dict in process memory) — fine for a
single-instance deployment. If you scale to multiple instances, swap
this for a shared store like Redis.
"""

import time
import threading
import os

# How many scans a single IP may start within the time window.
# Tighter defaults than the logged-in version, since this also protects
# public/no-login deployments from being used to hammer third-party domains.
MAX_SCANS = int(os.environ.get("RATE_LIMIT_MAX_SCANS", "3"))
WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", str(15 * 60)))  # 15 minutes

# Hard cap on scans running at the same time across ALL visitors, so one
# burst of traffic can't overload the free-tier instance.
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "3"))

_lock = threading.Lock()
_history: dict[str, list[float]] = {}
_active_scans = 0


def check_and_record(client_ip: str) -> tuple[bool, int]:
    """Returns (allowed, seconds_until_retry)."""
    now = time.time()
    with _lock:
        timestamps = _history.get(client_ip, [])
        timestamps = [t for t in timestamps if now - t < WINDOW_SECONDS]

        if len(timestamps) >= MAX_SCANS:
            oldest = min(timestamps)
            retry_in = int(WINDOW_SECONDS - (now - oldest))
            _history[client_ip] = timestamps
            return False, max(retry_in, 1)

        timestamps.append(now)
        _history[client_ip] = timestamps
        return True, 0


def try_acquire_slot() -> bool:
    """Call when a scan is about to start. Returns False if the server is
    already at MAX_CONCURRENT_SCANS — caller should reject the scan."""
    global _active_scans
    with _lock:
        if _active_scans >= MAX_CONCURRENT_SCANS:
            return False
        _active_scans += 1
        return True


def release_slot():
    global _active_scans
    with _lock:
        _active_scans = max(0, _active_scans - 1)
