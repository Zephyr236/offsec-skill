"""HTTP client with identity rotation, global rate limiting and backoff."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests

from .fingerprints import Fingerprint, FingerprintPool
from .politeness import ExponentialBackoff, RateLimiter


@dataclass
class HttpResult:
    status_code: int
    url: str
    headers: dict[str, str]
    content: bytes
    elapsed: float
    fingerprint: str
    history_entry: dict = field(default_factory=dict)

    @property
    def text(self) -> str:
        # Mock site is UTF-8; fall back gracefully.
        try:
            return self.content.decode("utf-8")
        except UnicodeDecodeError:
            return self.content.decode("latin-1", errors="replace")

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} for {self.url}", response=None)

    def json(self):
        import json

        return json.loads(self.text)


class HttpClient:
    def __init__(
        self,
        pool: FingerprintPool,
        limiter: RateLimiter,
        backoff: ExponentialBackoff,
        *,
        timeout: float = 10.0,
        max_retries: int = 4,
        log=None,
        base_url: str = "",
    ):
        self.pool = pool
        self.limiter = limiter
        self.backoff = backoff
        self.timeout = timeout
        self.max_retries = max_retries
        self.log = log or (lambda *_a, **_k: None)
        self.base_url = base_url
        self.history: list[dict] = []
        self.session = requests.Session()
        self.session.headers.clear()
        self.session.headers.update(pool.current.http_headers())
        self.session.headers["Connection"] = "keep-alive"
        self._apply_cookies_for_current_identity()

    # -- identity ---------------------------------------------------------
    def rotate_identity(self, *, stealth: bool | None = None) -> Fingerprint:
        if stealth:
            new = self.pool.with_stealth()
        else:
            new = self.pool.rotate()
        self.session.close()
        self.session = requests.Session()
        self.session.headers.clear()
        self.session.headers.update(new.http_headers())
        self.session.headers["Connection"] = "keep-alive"
        self.log("fingerprint", f"rotated -> {new.id} (ua_family={new.platform}, tz={new.tz})")
        return new

    def _apply_cookies_for_current_identity(self) -> None:
        # Nothing to restore; identities start without cookies by design.
        return

    def set_cookies(self, cookies: dict[str, str], base_url: str | None = None) -> None:
        """Replace the jar with cookies produced by a headless browser run."""
        self.session.cookies.clear()
        for name, value in cookies.items():
            self.session.cookies.set(name, value, domain=urlparse(base_url or self.base_url).hostname, path="/")

    def merge_cookies(self, cookies: dict[str, str], base_url: str | None = None) -> None:
        host = urlparse(base_url or self.base_url).hostname
        for name, value in cookies.items():
            self.session.cookies.set(name, value, domain=host, path="/")
        self.log("cookies", f"merged {len(cookies)} cookie(s) into current session")

    def adopt_browser_state(self, cookies: dict[str, str], user_agent: str, base_url: str) -> None:
        """After a browser solve, keep the same UA/session for follow-up requests."""
        self.session.cookies.clear()
        host = urlparse(base_url).hostname
        for name, value in cookies.items():
            self.session.cookies.set(name, value, domain=host, path="/")
        self.session.headers["User-Agent"] = user_agent

    # -- requests ---------------------------------------------------------
    def request(self, method: str, url: str, **kwargs) -> HttpResult:
        raise_on_error = kwargs.pop("raise_on_error", True)
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        last_exc: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            waited = self.limiter.acquire()
            started = time.monotonic()
            try:
                resp = self.session.request(method, url, **kwargs)
            except requests.RequestException as exc:
                last_exc = exc
                delay = self.backoff.delay(attempt)
                self.log(
                    "http",
                    f"{method} {url} network-error={type(exc).__name__} attempt={attempt} "
                    f"sleep={delay:.2f}s rate_wait={waited:.2f}s",
                )
                self._record(method, url, 0, time.monotonic() - started)
                time.sleep(delay)
                continue
            elapsed = time.monotonic() - started
            self._record(method, url, resp.status_code, elapsed)
            result = HttpResult(
                status_code=resp.status_code,
                url=resp.url,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=resp.content,
                elapsed=elapsed,
                fingerprint=self.pool.current.id,
            )
            self.log(
                "http",
                f"{method} {url} -> {resp.status_code} in {elapsed * 1000:.0f}ms "
                f"fp={self.pool.current.id} rate_wait={waited:.2f}s",
            )
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                retry_after = resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        delay = self.backoff.delay(attempt)
                else:
                    delay = self.backoff.delay(attempt)
                self.log("backoff", f"{resp.status_code} from {url}; sleeping {delay:.2f}s")
                time.sleep(delay)
                continue
            if resp.status_code >= 400 and raise_on_error:
                result.raise_for_status()
            return result
        assert last_exc is not None
        raise last_exc

    def get(self, url: str, **kwargs) -> HttpResult:
        return self.request("GET", url, **kwargs)

    def post_form(self, url: str, data: dict, **kwargs) -> HttpResult:
        referer = kwargs.pop("referer", url)
        headers = dict(kwargs.pop("headers", {}))
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        headers.setdefault("Referer", referer)
        headers.setdefault("Origin", f"{urlparse(url).scheme}://{urlparse(url).netloc}")
        headers.setdefault("Sec-Fetch-Site", "same-origin")
        headers.setdefault("Sec-Fetch-Mode", "navigate")
        headers.setdefault("Sec-Fetch-Dest", "document")
        headers.setdefault("Sec-Fetch-User", "?1")
        return self.request("POST", url, data=data, headers=headers, **kwargs)

    def post_json(self, url: str, payload: dict, **kwargs) -> HttpResult:
        referer = kwargs.pop("referer", url)
        headers = dict(kwargs.pop("headers", {}))
        headers.setdefault("Content-Type", "application/json")
        headers.setdefault("Referer", referer)
        return self.request("POST", url, json=payload, headers=headers, **kwargs)

    def _record(self, method: str, url: str, status: int, elapsed: float) -> None:
        self.history.append(
            {
                "t": time.time(),
                "method": method,
                "url": url,
                "status": status,
                "elapsed": elapsed,
                "fingerprint": self.pool.current.id,
            }
        )
