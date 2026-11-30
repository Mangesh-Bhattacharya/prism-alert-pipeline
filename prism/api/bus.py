"""In-process pub/sub for WebSocket fan-out.

Each subscriber gets a bounded queue. A client that stops reading is dropped
rather than allowed to apply back-pressure to the pipeline: a slow browser
tab must never be able to stall alert processing.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any


class EventBus:
    def __init__(self, maxsize: int = 200) -> None:
        self.maxsize = maxsize
        self._subs: set[asyncio.Queue] = set()
        self.dropped = 0

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self.maxsize)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs.discard(q)

    def publish(self, event_type: str, data: Any) -> None:
        msg = json.dumps({"type": event_type, "data": data}, default=str)
        for q in list(self._subs):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                # drop the oldest so a stalled client loses history, not liveness
                with contextlib.suppress(asyncio.QueueEmpty):
                    q.get_nowait()
                self.dropped += 1
                with contextlib.suppress(asyncio.QueueFull):
                    q.put_nowait(msg)

    @property
    def subscriber_count(self) -> int:
        return len(self._subs)
