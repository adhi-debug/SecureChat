"""In-memory sliding-window limits for a single SecureChat application process."""

import math
import time
from collections import deque
from threading import Lock
from typing import Callable


class SlidingWindowLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._events: dict[str, deque[float]] = {}
        self._windows: dict[str, float] = {}
        self._lock = Lock()
        self._last_cleanup = 0.0

    def consume(
        self,
        key: str,
        limit: int,
        window_seconds: float,
        cooldown_seconds: float = 0,
    ) -> int:
        now = self._clock()
        with self._lock:
            if now - self._last_cleanup >= 60:
                stale_keys = []
                for existing_key, existing_events in self._events.items():
                    existing_window = self._windows.get(existing_key, window_seconds)
                    while existing_events and now - existing_events[0] >= existing_window:
                        existing_events.popleft()
                    if not existing_events:
                        stale_keys.append(existing_key)
                for stale_key in stale_keys:
                    self._events.pop(stale_key, None)
                    self._windows.pop(stale_key, None)
                self._last_cleanup = now
            events = self._events.setdefault(key, deque())
            self._windows[key] = window_seconds
            while events and now - events[0] >= window_seconds:
                events.popleft()

            if len(events) >= limit:
                return max(1, math.ceil(window_seconds - (now - events[0])))
            if events and cooldown_seconds and now - events[-1] < cooldown_seconds:
                return max(1, math.ceil(cooldown_seconds - (now - events[-1])))

            events.append(now)
            return 0
