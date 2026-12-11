"""Token-bucket rate limiting, jitter and exponential backoff."""
from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional
from urllib.parse import urlparse


class TokenBucket:
    """Thread-safe token bucket.  ``rate_per_minute`` tokens refill steadily."""

    def __init__(
        self,
        rate_per_minute: float,
        burst: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if rate_per_minute <= 0:
            raise ValueError("rate_per_minute must be > 0")
        self.rate = rate_per_minute / 60.0
        self.capacity = max(burst, 1.0)
        self.tokens = self.capacity
        self.clock = clock
        self.sleep = sleep
        self.updated = clock()
        self.lock = threading.Lock()

    def _refill(self) -> None:
        now = self.clock()
        delta = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + delta * self.rate)
        self.updated = now

    def try_acquire(self, tokens: float = 1.0) -> float:
        """Return 0 if acquired, else the seconds the caller should wait."""
        with self.lock:
            self._refill()
            if self.tokens >= tokens:
                self.tokens -= tokens
                return 0.0
            return (tokens - self.tokens) / self.rate

    def acquire(self, tokens: float = 1.0, max_wait: Optional[float] = None) -> float:
        waited = 0.0
        while True:
            need = self.try_acquire(tokens)
            if need <= 0:
                return waited
            if max_wait is not None and waited + need > max_wait:
                raise TimeoutError(f"rate limit wait {need:.1f}s exceeds max_wait")
            self.sleep(need)
            waited += need


class DomainRateLimiter:
    """One bucket per host plus a small human-ish jitter before each request."""

    def __init__(
        self,
        rate_per_minute: float = 10.0,
        burst: float = 2.0,
        jitter: tuple[float, float] = (0.15, 0.6),
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rng: Optional[random.Random] = None,
    ):
        self.rate = rate_per_minute
        self.burst = burst
        self.jitter = jitter
        self.clock = clock
        self.sleep = sleep
        self.rng = rng or random.Random()
        self._buckets: Dict[str, TokenBucket] = {}
        self._lock = threading.Lock()
        self._last_request: Dict[str, float] = {}

    def bucket(self, domain: str) -> TokenBucket:
        with self._lock:
            if domain not in self._buckets:
                self._buckets[domain] = TokenBucket(
                    self.rate, self.burst, clock=self.clock, sleep=self.sleep
                )
            return self._buckets[domain]

    def acquire(self, url: str) -> float:
        domain = urlparse(url).netloc or "default"
        waited = self.bucket(domain).acquire()
        if self.jitter and self.jitter[1] > 0:
            j = self.rng.uniform(*self.jitter)
            self.sleep(j)
            waited += j
        self._last_request[domain] = self.clock()
        return waited


@dataclass
class Backoff:
    """Exponential backoff with full jitter, capped."""

    base: float = 1.5
    factor: float = 2.0
    max_delay: float = 120.0
    jitter: float = 0.35
    attempts: int = 0
    rng: random.Random = field(default_factory=random.Random)

    def next_delay(self) -> float:
        raw = min(self.max_delay, self.base * (self.factor ** self.attempts))
        self.attempts += 1
        if self.jitter:
            raw = raw * (1.0 - self.jitter + 2 * self.jitter * self.rng.random())
        return max(0.0, raw)

    def sleep_next(self) -> float:
        d = self.next_delay()
        time.sleep(d)
        return d

    def reset(self) -> None:
        self.attempts = 0


class CircuitBreaker:
    """Trip after N consecutive failures; cooldown before half-open."""

    def __init__(self, threshold: int = 3, cooldown: float = 60.0,
                 clock: Callable[[], float] = time.monotonic):
        self.threshold = threshold
        self.cooldown = cooldown
        self.clock = clock
        self.failures = 0
        self.opened_at: Optional[float] = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold and self.opened_at is None:
            self.opened_at = self.clock()

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    @property
    def is_open(self) -> bool:
        if self.opened_at is None:
            return False
        if self.clock() - self.opened_at >= self.cooldown:
            # half-open: allow one probe
            self.opened_at = None
            self.failures = max(0, self.threshold - 1)
            return False
        return True
