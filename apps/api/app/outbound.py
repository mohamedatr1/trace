"""Polite per-host outbound rate limiter (bounded, thread-safe).

Enforces a token bucket per destination host (OUTBOUND_PER_HOST_PER_MIN,
default 30; 0 disables the bucket) with a burst allowance (OUTBOUND_BURST,
default 5), plus an optional per-host minimum crawl delay learned from
robots.txt ``Crawl-delay`` (via ``set_crawl_delay``).

``wait_for_host(host, timeout=None)`` reserves the next permissible slot for
the host under a short lock and sleeps outside the lock, so slow hosts never
block requests to other hosts. Sleeps are capped at MAX_SLEEP_SECONDS (30s)
per call; a request that needs longer sleeps up to the cap and the remainder
is charged on the next call (crawl-delay / limiter state advances only by the
time actually slept).

The monotonic clock and sleep are module-level hooks (``_time_fn`` /
``_sleep_fn``) so tests can run deterministically with a fake clock. State is
kept in bounded ordered dicts (LRU eviction) to avoid unbounded memory growth
from arbitrary hostnames; ``reset()`` clears all state for tests.
"""
import threading
import time
from collections import OrderedDict

from .config import get_settings

MAX_SLEEP_SECONDS = 30.0
MAX_TRACKED_HOSTS = 2048
MAX_CRAWL_DELAY_SECONDS = 60.0

_time_fn = time.monotonic
_sleep_fn = time.sleep

_lock = threading.Lock()
# host -> {"tokens": float, "last_refill": float, "last_request": float|None}
_hosts: "OrderedDict[str, dict]" = OrderedDict()
_crawl_delays: "OrderedDict[str, float]" = OrderedDict()


def _normalize_host(host) -> str:
    if host is None:
        return ""
    h = str(host).strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _trim(mapping: "OrderedDict"):
    while len(mapping) > MAX_TRACKED_HOSTS:
        mapping.popitem(last=False)


def _limiter_config():
    """Read current limiter settings (env/runtime override aware)."""
    try:
        s = get_settings()
        per_min = int(getattr(s, "outbound_per_host_per_min", 30))
        burst = int(getattr(s, "outbound_burst", 5))
    except Exception:
        try:
            per_min = int(
                __import__("os").getenv("OUTBOUND_PER_HOST_PER_MIN", "30") or 30)
        except (TypeError, ValueError):
            per_min = 30
        try:
            burst = int(__import__("os").getenv("OUTBOUND_BURST", "5") or 5)
        except (TypeError, ValueError):
            burst = 5
    return max(0, per_min), max(1, burst)


def set_crawl_delay(host, seconds):
    """Set (or clear with <=0) the minimum seconds between requests to host.

    Values are clamped to [0, MAX_CRAWL_DELAY_SECONDS].
    """
    h = _normalize_host(host)
    if not h:
        return
    try:
        delay = float(seconds)
    except (TypeError, ValueError):
        return
    if delay <= 0:
        with _lock:
            _crawl_delays.pop(h, None)
        return
    delay = min(delay, MAX_CRAWL_DELAY_SECONDS)
    with _lock:
        _crawl_delays[h] = delay
        _crawl_delays.move_to_end(h)
        _trim(_crawl_delays)


def get_crawl_delay(host) -> float:
    h = _normalize_host(host)
    if not h:
        return 0.0
    with _lock:
        d = _crawl_delays.get(h, 0.0)
        if h in _crawl_delays:
            _crawl_delays.move_to_end(h)
        return float(d)


def reset():
    """Clear all limiter state (for tests)."""
    with _lock:
        _hosts.clear()
        _crawl_delays.clear()


def wait_for_host(host, timeout=None):
    """Wait until a request to `host` is allowed; returns seconds slept.

    `timeout` caps this single call's sleep (never more than
    MAX_SLEEP_SECONDS). Unconsumed wait remains charged to the host and is
    served on subsequent calls.
    """
    h = _normalize_host(host)
    if not h:
        return 0.0
    per_min, burst = _limiter_config()
    rate = (per_min / 60.0) if per_min > 0 else 0.0
    try:
        cap = MAX_SLEEP_SECONDS
        if timeout is not None:
            cap = min(cap, max(0.0, float(timeout)))
    except (TypeError, ValueError):
        cap = MAX_SLEEP_SECONDS

    with _lock:
        now = float(_time_fn())
        crawl_delay = float(_crawl_delays.get(h, 0.0))
        state = _hosts.get(h)
        if state is None:
            state = {"tokens": float(burst), "last_refill": now,
                     "last_request": None}
            _hosts[h] = state
        else:
            _hosts.move_to_end(h)
        _trim(_hosts)

        if rate <= 0.0 and crawl_delay <= 0.0:
            # Limiter disabled for this host: record the request time only.
            state["last_request"] = now
            state["last_refill"] = now
            state["tokens"] = float(burst)
            return 0.0

        # Effective token balance at `now`.
        elapsed = max(0.0, now - float(state["last_refill"]))
        tokens = min(float(burst), float(state["tokens"]) + elapsed * rate)
        state["tokens"] = tokens
        state["last_refill"] = now

        allowed_at = now
        if crawl_delay > 0.0 and state["last_request"] is not None:
            allowed_at = max(allowed_at, float(state["last_request"]) + crawl_delay)
        if rate > 0.0:
            if tokens >= 1.0:
                token_ready_at = now
            else:
                token_ready_at = now + (1.0 - tokens) / rate
            allowed_at = max(allowed_at, token_ready_at)

        wait = max(0.0, allowed_at - now)
        # Never sleep longer than the per-call cap. State advances only by the
        # time actually slept so any remaining wait applies to the next call.
        credit = min(wait, cap)
        effective_at = now + credit
        if rate > 0.0:
            refilled = min(
                float(burst),
                tokens + max(0.0, effective_at - now) * rate)
            state["tokens"] = max(0.0, refilled - 1.0)
            state["last_refill"] = effective_at
        state["last_request"] = effective_at
        sleep_for = credit

    if sleep_for > 0.0:
        _sleep_fn(sleep_for)
    return sleep_for