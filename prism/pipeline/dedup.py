"""Fingerprint-based suppression with a sliding window."""
from __future__ import annotations

import threading
import time
from collections import deque


class Deduper:
    def __init__(self, window_s: int = 300) -> None:
        self.window_s = window_s
        self._seen: dict[str, deque[float]] = {}
        self._first: dict[str, float] = {}
        self._lock = threading.Lock()

    def observe(self, fingerprint: str, now: float | None = None) -> tuple[int, float]:
        """Record an occurrence. Returns (count_in_window, first_seen_ever)."""
        now = now if now is not None else time.time()
        with self._lock:
            dq = self._seen.setdefault(fingerprint, deque())
            cutoff = now - self.window_s
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            first = self._first.setdefault(fingerprint, now)
            return len(dq), first

    def prune(self, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        cutoff = now - self.window_s
        with self._lock:
            for fp in list(self._seen):
                dq = self._seen[fp]
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if not dq:
                    del self._seen[fp]
