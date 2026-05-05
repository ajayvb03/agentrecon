"""Async rate limiter for HTTP probing.

All discovery modules share one limiter per scan so the configured
requests-per-second budget is respected across concurrent probes.
"""
from __future__ import annotations

import asyncio


class RateLimiter:
    """Token-bucket rate limiter safe for use across concurrent coroutines.

    acquire() serialises callers via an asyncio.Lock so the real request
    rate never exceeds 1/delay rps regardless of how many probes run in
    parallel.  Pass delay=0 (or delay<=0) for unlimited throughput (tests).
    """

    def __init__(self, delay: float) -> None:
        self._delay = max(delay, 0.0)
        self._lock = asyncio.Lock()
        self._last: float = 0.0

    async def acquire(self) -> None:
        if self._delay == 0.0:
            return
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            wait = self._delay - (now - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = asyncio.get_running_loop().time()
