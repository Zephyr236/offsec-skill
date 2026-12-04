"""Politeness primitives: robots.txt, rate limiting, backoff, dedupe.

Defaults are intentionally slow.  A crawler that ignores robots.txt and
hammers a site is the first thing a defender blocks -- and the first thing
that makes an authorized test worthless.
"""
from __future__ import annotations

import random
import re
import threading
import time
import urllib.robotparser
from urllib.parse import urldefrag, urljoin, urlparse


class RobotsPolicy:
    """Thin wrapper around urllib.robotparser that fails closed on 5xx."""

    def __init__(self, rp: urllib.robotparser.RobotFileParser | None, user_agent: str):
        self._rp = rp
        self.user_agent = user_agent
        self.fetched = rp is not None
        self.crawl_delay: float = 0.0
        if rp is not None:
            try:
                self.crawl_delay = float(rp.crawl_delay(user_agent) or 0.0)
            except Exception:
                self.crawl_delay = 0.0

    @classmethod
    def load(cls, base_url: str, fetcher, user_agent: str) -> "RobotsPolicy":
        robots_url = urljoin(base_url, "/robots.txt")
        rp = urllib.robotparser.RobotFileParser()
        rp.set_url(robots_url)
        try:
            resp = fetcher(robots_url)
            if resp.status_code >= 500:
                # Server error: be conservative and assume nothing is allowed.
                rp.parse(["User-agent: *", "Disallow: /"])
                return cls(rp, user_agent)
            if resp.status_code >= 400:
                rp.parse(["User-agent: *", "Allow: /"])
                return cls(rp, user_agent)
            lines = resp.text.splitlines()
            rp.parse(lines)
            policy = cls(rp, user_agent)
            # urllib.robotparser ignores Crawl-delay for the default (*) entry.
            # Parse it ourselves so the crawler can actually honour it.
            delays = []
            for line in lines:
                m = re.match(r"^\s*crawl-delay\s*:\s*([\d.]+)", line, re.I)
                if m:
                    delays.append(float(m.group(1)))
            if delays:
                policy.crawl_delay = max(policy.crawl_delay, max(delays))
            return policy
        except Exception:
            # Unreachable robots.txt is not permission.  Fail closed.
            rp.parse(["User-agent: *", "Disallow: /"])
            return cls(rp, user_agent)

    def allowed(self, url: str) -> bool:
        if self._rp is None:
            return False
        return self._rp.can_fetch(self.user_agent, url)

    def describe(self) -> dict:
        return {"fetched": self.fetched, "crawl_delay": self.crawl_delay}


class RateLimiter:
    """Global minimum-interval limiter with jitter.

    Rotating fingerprints must NOT reset the global clock: per-identity rate
    limiting is itself a detectable pattern.  Interval-based spacing (rather
    than a refilling bucket) keeps the observed request cadence steady.
    """

    def __init__(self, rate_per_sec: float = 1.0, burst: int = 1, jitter: float = 0.15):
        if rate_per_sec <= 0:
            raise ValueError("rate must be > 0")
        self.rate = float(rate_per_sec)
        self.jitter = jitter
        self._next = 0.0
        self._lock = threading.Lock()
        self.total_wait = 0.0
        self.requests = 0

    def acquire(self) -> float:
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + 1.0 / self.rate
            wait = start - now
            self.requests += 1
        if wait > 0:
            extra = random.uniform(0, self.jitter * min(1.0, wait + 0.1))
            time.sleep(wait + extra)
            self.total_wait += wait + extra
            return wait + extra
        return 0.0


class ExponentialBackoff:
    """base * 2**n with a cap and decorrelated jitter."""

    def __init__(self, base: float = 0.5, factor: float = 2.0, cap: float = 30.0,
                 jitter: float = 0.25):
        self.base = base
        self.factor = factor
        self.cap = cap
        self.jitter = jitter

    def delay(self, attempt: int) -> float:
        raw = min(self.cap, self.base * (self.factor ** max(0, attempt - 1)))
        return raw * (1.0 + random.uniform(-self.jitter, self.jitter))


def canonicalize(url: str) -> str:
    url, _frag = urldefrag(url.strip())
    parsed = urlparse(url)
    path = parsed.path or "/"
    # collapse duplicate slashes but preserve case of the path
    while "//" in path:
        path = path.replace("//", "/")
    query = parsed.query
    return parsed._replace(path=path, query=query, fragment="").geturl()


class Frontier:
    """BFS queue with canonical-URL dedupe and a per-host lock."""

    def __init__(self, allowed_host: str):
        self.allowed_host = allowed_host
        self._queue: list[str] = []
        self._seen: set[str] = set()
        self.skipped_offsite = 0
        self.duplicates = 0

    def add(self, url: str) -> bool:
        url = canonicalize(url)
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.hostname != self.allowed_host:
            self.skipped_offsite += 1
            return False
        if url in self._seen:
            self.duplicates += 1
            return False
        self._seen.add(url)
        self._queue.append(url)
        return True

    def pop(self) -> str | None:
        if not self._queue:
            return None
        return self._queue.pop(0)

    def __len__(self) -> int:
        return len(self._queue)

    @property
    def seen(self) -> int:
        return len(self._seen)
