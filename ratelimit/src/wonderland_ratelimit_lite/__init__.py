"""Wonderland Rate Limit Lite: a tiny, dependency-free, in-memory rate limiter.

Free and MIT licensed. Need limits shared across worker processes, several
limits checked atomically, hashed keys or HTTP headers? See Wonderland Rate
Limit Core: https://1173803826934.gumroad.com/
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional

__all__ = ["RateLimiter", "Decision", "RateLimited"]
__version__ = "0.1.0"


@dataclass(frozen=True)
class Decision:
    """Result of one rate-limit check."""

    allowed: bool
    remaining: int
    retry_after: float  # seconds until the next request would be allowed (0 if allowed)
    reset_after: float  # seconds until the bucket is completely full again

    def __bool__(self) -> bool:
        return self.allowed


class RateLimited(Exception):
    """Raised by :meth:`RateLimiter.check` when a request is over the limit."""

    def __init__(self, key: str, decision: Decision) -> None:
        super().__init__(f"rate limit exceeded for {key!r}; retry after {decision.retry_after:.2f}s")
        self.key = key
        self.decision = decision


class RateLimiter:
    """Smooth token-bucket limiter (GCRA) kept in process memory.

    ``RateLimiter(5, per=60)`` allows 5 requests per 60 seconds for each key,
    spread evenly, with up to ``burst`` requests at once (default: ``rate``).
    Thread-safe. State lives in this process only.
    """

    def __init__(
        self,
        rate: int,
        per: float = 1.0,
        *,
        burst: Optional[int] = None,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 100_000,
    ) -> None:
        if rate <= 0 or per <= 0:
            raise ValueError("rate and per must be positive")
        burst = rate if burst is None else burst
        if burst <= 0:
            raise ValueError("burst must be positive")
        self.rate = rate
        self.per = float(per)
        self.burst = burst
        self._interval = self.per / rate
        self._tolerance = self._interval * (burst - 1)
        self._clock = clock
        self._max_keys = max_keys
        self._tat: Dict[str, float] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, cost: int = 1) -> Decision:
        """Record ``cost`` requests for ``key`` if allowed, and return the decision."""
        if cost < 1:
            raise ValueError("cost must be >= 1")
        if cost > self.burst:
            raise ValueError("cost cannot exceed burst")
        with self._lock:
            now = self._clock()
            tat = max(self._tat.get(key, now), now)
            new_tat = tat + self._interval * cost
            allow_at = new_tat - self._interval - self._tolerance
            if allow_at > now:
                return Decision(
                    allowed=False,
                    remaining=self._remaining(tat, now),
                    retry_after=allow_at - now,
                    reset_after=tat - now,
                )
            self._tat[key] = new_tat
            if len(self._tat) > self._max_keys:
                self._purge(now)
            return Decision(
                allowed=True,
                remaining=self._remaining(new_tat, now),
                retry_after=0.0,
                reset_after=new_tat - now,
            )

    def check(self, key: str, cost: int = 1) -> Decision:
        """Like :meth:`hit` but raises :class:`RateLimited` when not allowed."""
        decision = self.hit(key, cost)
        if not decision.allowed:
            raise RateLimited(key, decision)
        return decision

    def reset(self, key: str) -> None:
        """Forget ``key`` (for example after a successful login)."""
        with self._lock:
            self._tat.pop(key, None)

    def _remaining(self, tat: float, now: float) -> int:
        used = (tat - now) / self._interval
        return max(0, int(self.burst - used + 1e-9))

    def _purge(self, now: float) -> None:
        for k in [k for k, t in self._tat.items() if t <= now]:
            del self._tat[k]
        while len(self._tat) > self._max_keys:
            self._tat.pop(next(iter(self._tat)))
