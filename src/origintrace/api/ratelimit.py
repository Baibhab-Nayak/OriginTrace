"""In-memory, thread-safe sliding-window rate limiter and client IP helper."""

import ipaddress
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from fastapi import Request

from origintrace.api.errors import ApiError

DEFAULT_RULES: dict[str, tuple[int, int]] = {
    "login_ip": (10, 300),
    "login_email_failures": (5, 900),
    "register_ip": (5, 3600),
    "verify_ip": (60, 60),
    "records_user": (60, 3600),
}


class RateLimiter:
    """Thread-safe, memory-bounded, in-memory sliding-window rate limiter.

    Note: State is kept in-memory per process, so limits reset on restart and
    are not shared across multiple worker processes.
    """

    def __init__(
        self,
        rules: dict[str, tuple[int, int]] | None = None,
        *,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10000,
    ) -> None:
        self._rules = dict(rules) if rules is not None else dict(DEFAULT_RULES)
        self._enabled = enabled
        self._clock = clock
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._store: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()

    def _prune(
        self, events: deque[float], now: float, window: int
    ) -> None:
        cutoff = now - window
        while events and events[0] <= cutoff:
            events.popleft()

    def _get_events(self, bucket: str, key: str) -> deque[float]:
        full_key = (bucket, key)
        events = self._store.get(full_key)
        if events is None:
            events = deque()
            self._store[full_key] = events
            while len(self._store) > self._max_keys:
                self._store.popitem(last=False)
        else:
            self._store.move_to_end(full_key)
        return events

    def check(self, bucket: str, key: str, *, consume: bool = True) -> None:
        """Check whether (bucket, key) is within its limit; raise 429 if not."""
        if bucket not in self._rules:
            raise KeyError(bucket)
        if not self._enabled:
            return

        max_events, window = self._rules[bucket]
        now = self._clock()
        with self._lock:
            events = self._get_events(bucket, key)
            self._prune(events, now, window)
            if len(events) >= max_events:
                oldest = events[0]
                remaining = (oldest + window) - now
                retry_after = max(1, int(math.ceil(remaining)))
                raise ApiError(
                    status_code=429,
                    code="rate_limited",
                    message="Too many requests. Try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            if consume:
                events.append(now)

    def hit(self, bucket: str, key: str) -> None:
        """Record an event for (bucket, key) without checking the limit."""
        if bucket not in self._rules:
            raise KeyError(bucket)
        if not self._enabled:
            return

        _max_events, window = self._rules[bucket]
        now = self._clock()
        with self._lock:
            events = self._get_events(bucket, key)
            self._prune(events, now, window)
            events.append(now)

    def reset(self, bucket: str, key: str) -> None:
        """Forget all recorded events for (bucket, key)."""
        if bucket not in self._rules:
            raise KeyError(bucket)
        with self._lock:
            self._store.pop((bucket, key), None)


def client_ip(request: Request, trust_forwarded_for: bool) -> str:
    """Resolve client IP from socket or validated X-Forwarded-For header."""
    fallback = (
        request.client.host
        if request.client and request.client.host
        else "unknown"
    )
    if trust_forwarded_for:
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            candidate = xff.split(",")[0].strip()
            if candidate:
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    pass
    return fallback
