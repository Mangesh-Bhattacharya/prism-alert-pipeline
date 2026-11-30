"""Synthetic alert source. Drives the live demo."""
from __future__ import annotations

import asyncio
import random
import time

from ..pipeline.normalize import normalize
from . import scenarios


class AlertGenerator:
    def __init__(self, pipeline, rate_per_s: float = 0.8, seed: int = 0) -> None:
        self.pipeline = pipeline
        self.rate = max(0.01, rate_per_s)
        self.rng = random.Random(seed or None)
        self._task: asyncio.Task | None = None
        self.emitted = 0
        self.paused = False

    async def _loop(self) -> None:
        while True:
            try:
                if not self.paused:
                    await self.emit_once()
                # jittered interval; a constant tick looks synthetic
                base = 1.0 / self.rate
                await asyncio.sleep(base * self.rng.uniform(0.45, 1.65))
            except asyncio.CancelledError:
                return
            except Exception:
                await asyncio.sleep(1.0)

    async def emit_once(self, builder=None) -> int:
        events = builder(self.rng) if builder else scenarios.sample(self.rng)
        n = 0
        for ev in events:
            ev.setdefault("_ts", time.time())
            await self.pipeline.submit(normalize(ev))
            self.emitted += 1
            n += 1
            if len(events) > 1:
                # stages of one campaign arrive seconds apart, not simultaneously
                await asyncio.sleep(self.rng.uniform(0.4, 1.4))
        return n

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
