"""Polite challenge-solving crawler for the authorized mock target.

Usage:
    python3 -m crawler.crawler --base-url http://127.0.0.1:8765
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

from .fingerprints import FingerprintPool
from .http_client import HttpClient
from .politeness import ExponentialBackoff, Frontier, RateLimiter, RobotsPolicy
from .solvers import Challenge, SolverContext, available, get_solver, load_plugin

ITEM_RE = re.compile(
    r'<li class="item" data-sku="([^"]+)" data-title="([^"]+)" data-price="([^"]+)"'
)
TOKEN_RE = re.compile(r'<input type="hidden" name="token" value="([^"]+)"')
ACTION_RE = re.compile(r'<form[^>]*id="challenge-form"[^>]*action="([^"]+)"')
TEXT_IMG_RE = re.compile(r'<img id="captcha" src="([^"]+)"')
SLIDER_BG_RE = re.compile(r'<img id="slider-bg" src="([^"]+)"[^>]*width="(\d+)"[^>]*height="(\d+)"')
SLIDER_PIECE_RE = re.compile(
    r'<img id="slider-piece" src="([^"]+)"[^>]*width="(\d+)"[^>]*height="(\d+)"'
)


class LinkParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if href:
            self.links.append(urljoin(self.base_url, href))

    def error(self, message):  # pragma: no cover - py3.10 compat
        pass


@dataclass
class CrawlerConfig:
    base_url: str = "http://127.0.0.1:8765"
    max_pages: int = 30
    max_seconds: float = 180.0
    rate: float = 2.0
    timeout: float = 15.0
    max_challenge_attempts: int = 4
    artifacts_dir: str = "artifacts"
    results_dir: str = "results"
    solver_module: str | None = None
    js_solver: str = "browser"  # browser | static
    user_agent_note: str = "+authorized-test"


@dataclass
class Attempt:
    kind: str
    solver: str
    ok: bool
    confidence: float
    answer: str | None
    reason: str | None
    fingerprint: str
    elapsed_ms: int
    detail: dict = field(default_factory=dict)


class Crawler:
    def __init__(self, cfg: CrawlerConfig):
        self.cfg = cfg
        self.logs: list[str] = []
        self.attempts: list[Attempt] = []
        self.rotations: list[dict] = []
        self.pages: list[dict] = []
        self.items: dict[str, dict] = {}
        self.solved: dict[str, int] = {}
        self.errors: list[str] = []
        self.disallowed: list[str] = []
        self.stopped_reason = "queue_empty"
        self._t0 = 0.0

        self.pool = FingerprintPool()
        self.limiter = RateLimiter(rate_per_sec=cfg.rate, burst=1, jitter=0.25)
        self.backoff = ExponentialBackoff(base=0.5, factor=2.0, cap=8.0)
        self.http_backoff = ExponentialBackoff(base=0.5, factor=2.0, cap=8.0)
        self.http = HttpClient(
            self.pool, self.limiter, self.http_backoff,
            timeout=cfg.timeout, log=self.log, base_url=cfg.base_url,
        )
        self.robots: RobotsPolicy | None = None
        self.frontier: Frontier | None = None

    # -- logging ----------------------------------------------------------
    def log(self, category: str, message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {category:<10} {message}"
        self.logs.append(line)
        print(line, flush=True)

    # -- setup ------------------------------------------------------------
    def _setup(self) -> None:
        host = urlparse(self.cfg.base_url).hostname or "127.0.0.1"
        self.frontier = Frontier(host)
        self.robots = RobotsPolicy.load(
            self.cfg.base_url,
            fetcher=lambda url: self.http.get(url, raise_on_error=False),
            user_agent=self.pool.current.ua,
        )
        if self.robots.crawl_delay > 0:
            capped = 1.0 / self.robots.crawl_delay
            if capped < self.limiter.rate:
                self.limiter.rate = capped
            self.log(
                "robots",
                f"crawl-delay={self.robots.crawl_delay:g}s -> rate capped at "
                f"{self.limiter.rate:.2f} req/s",
            )
        else:
            self.log("robots", f"crawl-delay=none; using {self.limiter.rate:.2f} req/s")
        self.frontier.add(self.cfg.base_url)
        self.log("start", f"target={self.cfg.base_url} max_pages={self.cfg.max_pages}")

    # -- page helpers -----------------------------------------------------
    def _parse_challenge(self, page_url: str, resp, kind: str) -> Challenge:
        html = resp.text
        data: dict = {}
        m = ACTION_RE.search(html)
        data["action"] = urljoin(page_url, m.group(1)) if m else page_url
        m = TOKEN_RE.search(html)
        if m:
            data["token"] = m.group(1)
        if kind == "text":
            m = TEXT_IMG_RE.search(html)
            if m:
                data["image_url"] = urljoin(page_url, m.group(1))
        elif kind == "slider":
            m = SLIDER_BG_RE.search(html)
            if m:
                data["bg_url"] = urljoin(page_url, m.group(1))
                data["width"] = int(m.group(2))
                data["height"] = int(m.group(3))
            m = SLIDER_PIECE_RE.search(html)
            if m:
                data["piece_url"] = urljoin(page_url, m.group(1))
                data["piece_w"] = int(m.group(2))
                data["piece_h"] = int(m.group(3))
        return Challenge(
            kind=kind,
            page_url=page_url,
            html=html,
            data=data,
            http_status=resp.status_code,
            headers=resp.headers,
        )

    def _extract(self, page_url: str, resp) -> tuple[list[dict], list[str]]:
        html = resp.text
        found = [
            {"sku": m.group(1), "title": unescape(m.group(2)), "price": m.group(3),
             "page": page_url}
            for m in ITEM_RE.finditer(html)
        ]
        parser = LinkParser(page_url)
        try:
            parser.feed(html)
        except Exception:
            pass
        return found, parser.links

    # -- challenge handling ----------------------------------------------
    def _submit(self, kind: str, challenge: Challenge, answer: str | None):
        form = {"token": challenge.data.get("token", "")}
        if kind == "text":
            form["answer"] = answer or ""
        elif kind == "slider":
            form["x"] = answer or ""
        else:
            raise ValueError(f"no submit path for kind={kind}")
        resp = self.http.post_form(
            challenge.data["action"], form, referer=challenge.page_url, raise_on_error=False
        )
        try:
            payload = resp.json()
        except Exception:
            payload = {}
        if 200 <= resp.status_code < 300 and payload.get("ok"):
            return True, None, payload
        reason = payload.get("reason") or f"http_{resp.status_code}"
        return False, reason, payload

    def _rotate(self, reason: str, stealth: bool) -> None:
        before = self.pool.current.id
        new = self.http.rotate_identity(stealth=stealth)
        self.rotations.append(
            {"reason": reason, "from": before, "to": new.id,
             "stealth": new.stealth_browser, "t": round(time.time() - self._t0, 2)}
        )
        self.log("identity", f"rotation reason={reason} {before} -> {new.id} "
                             f"(stealth={new.stealth_browser})")

    def _should_retry(self, reason: str | None, attempt: int) -> bool:
        if attempt >= self.cfg.max_challenge_attempts:
            self.log("challenge", f"giving up after {attempt} attempts (reason={reason})")
            return False
        stealth = reason in ("fingerprint_blocked", "blocked")
        if reason in ("wrong_answer", "low_confidence", "ambiguous_match", "challenge_still_present"):
            rotate = attempt >= 2
        else:
            rotate = True
        if rotate:
            self._rotate(reason or "unknown", stealth)
        delay = self.backoff.delay(attempt)
        self.log("backoff", f"reason={reason} attempt={attempt} sleeping {delay:.2f}s")
        time.sleep(delay)
        return True

    def _refetch(self, url: str):
        try:
            return self.http.get(url)
        except requests.RequestException as exc:
            self.errors.append(f"{url}: refetch failed: {type(exc).__name__}")
            self.log("error", f"refetch {url} failed: {type(exc).__name__}")
            return None

    def _handle_challenge(self, page_url: str, resp):
        kind = resp.headers.get("x-challenge", "")
        for attempt in range(1, self.cfg.max_challenge_attempts + 1):
            if kind == "blocked":
                self.log("challenge", "server says this identity is blocked; rotating")
                if not self._should_retry("blocked", attempt):
                    return None
                resp = self._refetch(page_url)
                if resp is None:
                    return None
                kind = resp.headers.get("x-challenge", "")
                if not kind:
                    return resp
                continue

            challenge = self._parse_challenge(page_url, resp, kind)
            if kind == "js" and self.cfg.js_solver == "static":
                solver = get_solver("js-static")
            else:
                solver = get_solver(kind)
            ctx = SolverContext(self.http, self.pool.current, self.cfg.artifacts_dir, self.log)
            started = time.monotonic()
            self.log("challenge", f"kind={kind} solver={solver.name} fp={self.pool.current.id} "
                                  f"attempt={attempt}")
            result = solver.solve(challenge, ctx)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            self.attempts.append(
                Attempt(kind=kind, solver=result.solver or solver.name, ok=result.ok,
                        confidence=result.confidence, answer=result.answer,
                        reason=result.detail.get("reason"), fingerprint=self.pool.current.id,
                        elapsed_ms=elapsed_ms, detail=result.detail)
            )
            self.log("solver", f"{result.summary()} ({elapsed_ms}ms)")

            if result.ok:
                if kind == "js":
                    if result.detail.get("browser_session"):
                        self.http.adopt_browser_state(result.cookies, ctx.profile.ua,
                                                      self.cfg.base_url)
                    else:
                        self.http.merge_cookies(result.cookies, self.cfg.base_url)
                    content = self.http.get(page_url)
                    if content.status_code == 200 and not content.headers.get("x-challenge"):
                        self.solved[kind] = self.solved.get(kind, 0) + 1
                        self.log("challenge", f"{kind}: cleared, protected content received")
                        return content
                    reason = "challenge_still_present"
                    self.log("challenge", f"{kind}: cookie set but page still gated")
                else:
                    ok, reason, payload = self._submit(kind, challenge, result.answer)
                    if ok:
                        content = self.http.get(page_url)
                        if content.status_code == 200 and not content.headers.get("x-challenge"):
                            self.solved[kind] = self.solved.get(kind, 0) + 1
                            self.log("challenge", f"{kind}: cleared, protected content received")
                            return content
                        reason = "challenge_still_present"
                    self.attempts[-1].detail["submit_reason"] = reason
                    self.log("challenge", f"{kind}: submit rejected reason={reason}")
            else:
                reason = result.detail.get("reason") or "solver_failed"

            if not self._should_retry(reason, attempt):
                return None
            resp = self._refetch(page_url)
            if resp is None:
                return None
            kind = resp.headers.get("x-challenge", "")
            if not kind:
                return resp
        return None

    # -- crawl ------------------------------------------------------------
    def run(self) -> dict:
        self._t0 = time.time()
        os.makedirs(self.cfg.artifacts_dir, exist_ok=True)
        os.makedirs(self.cfg.results_dir, exist_ok=True)
        self._setup()
        if self.cfg.solver_module:
            loaded = load_plugin(self.cfg.solver_module)
            self.log("plugin", f"loaded solver module {self.cfg.solver_module}: {loaded}")
        self.log("solvers", f"registered: {available()}")

        pages = 0
        try:
            while (
                self.frontier is not None
                and len(self.frontier) > 0
                and pages < self.cfg.max_pages
                and time.time() - self._t0 < self.cfg.max_seconds
            ):
                url = self.frontier.pop()
                assert url is not None
                if self.robots and not self.robots.allowed(url):
                    self.disallowed.append(url)
                    self.log("robots", f"skip disallowed {urlparse(url).path}")
                    continue
                try:
                    resp = self.http.get(url)
                except requests.RequestException as exc:
                    self.errors.append(f"{url}: {type(exc).__name__}: {exc}")
                    self.log("error", f"{url} -> {type(exc).__name__}")
                    continue

                if resp.headers.get("x-challenge"):
                    resp = self._handle_challenge(url, resp)
                    if resp is None:
                        self.errors.append(f"{url}: challenge not cleared")
                        continue
                if resp.headers.get("x-challenge"):
                    self.errors.append(f"{url}: challenge still present")
                    continue

                found, links = self._extract(url, resp)
                for item in found:
                    self.items.setdefault(item["sku"], item)
                for link in links:
                    if self.frontier.add(link):
                        pass
                pages += 1
                self.pages.append(
                    {"url": url, "status": resp.status_code, "items": len(found),
                     "links": len(links), "fingerprint": self.pool.current.id}
                )
                self.log("page", f"{urlparse(url).path} items={len(found)} "
                                 f"links={len(links)} total_items={len(self.items)}")
            else:
                self.stopped_reason = (
                    "max_pages" if pages >= self.cfg.max_pages
                    else "max_seconds" if time.time() - self._t0 >= self.cfg.max_seconds
                    else "queue_empty"
                )
        except KeyboardInterrupt:
            self.stopped_reason = "interrupted"
            self.log("stop", "Ctrl-C: writing partial report")

        duration = time.time() - self._t0
        self.log("done", f"pages={pages} items={len(self.items)} "
                         f"challenges={self.solved} rotations={len(self.rotations)} "
                         f"in {duration:.1f}s")

        report = self._build_report(duration, pages)
        self._write(report)
        return report

    # -- report -----------------------------------------------------------
    def _build_report(self, duration: float, pages: int) -> dict:
        hist = self.http.history
        times = [h["t"] for h in hist]
        gaps = [round((b - a) * 1000, 1) for a, b in zip(times, times[1:])]
        return {
            "target": self.cfg.base_url,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(duration, 2),
            "stopped_reason": self.stopped_reason,
            "summary": {
                "pages_crawled": pages,
                "items_unique": len(self.items),
                "challenges_solved": self.solved,
                "challenge_attempts": len(self.attempts),
                "solver_successes": sum(1 for a in self.attempts if a.ok),
                "fingerprint_rotations": len(self.rotations),
                "http_requests": len(hist),
                "robots_disallowed_skipped": len(self.disallowed),
                "errors": len(self.errors),
            },
            "challenges": [
                {
                    "kind": a.kind, "solver": a.solver, "ok": a.ok,
                    "confidence": round(a.confidence, 3), "answer": a.answer,
                    "reason": a.reason, "fingerprint": a.fingerprint,
                    "elapsed_ms": a.elapsed_ms,
                    "detail": _trim(a.detail),
                }
                for a in self.attempts
            ],
            "fingerprints": {
                **self.pool.snapshot(),
                "rotation_events": self.rotations,
            },
            "politeness": {
                "robots": self.robots.describe() if self.robots else None,
                "rate_limit_rps": round(self.limiter.rate, 2),
                "rate_wait_total_s": round(self.limiter.total_wait, 2),
                "request_interval_ms": {
                    "min": min(gaps) if gaps else None,
                    "median": statistics.median(gaps) if gaps else None,
                    "max": max(gaps) if gaps else None,
                },
                "dedupe_skipped": self.frontier.duplicates if self.frontier is not None else 0,
                "offsite_skipped": self.frontier.skipped_offsite if self.frontier is not None else 0,
                "disallowed": [urlparse(u).path for u in self.disallowed],
            },
            "items": sorted(self.items.values(), key=lambda x: x["sku"]),
            "pages": self.pages,
            "errors": self.errors,
            "http_history": [
                {
                    "t": round(h["t"] - self._t0, 2),
                    "method": h["method"],
                    "path": urlparse(h["url"]).path,
                    "status": h["status"],
                    "fingerprint": h["fingerprint"],
                }
                for h in hist
            ],
        }

    def _write(self, report: dict) -> None:
        os.makedirs(self.cfg.results_dir, exist_ok=True)
        os.makedirs(self.cfg.artifacts_dir, exist_ok=True)
        with open(os.path.join(self.cfg.results_dir, "crawl_report.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, default=str)
        with open(os.path.join(self.cfg.results_dir, "crawl.log"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.logs) + "\n")
        with open(os.path.join(self.cfg.results_dir, "items.json"), "w", encoding="utf-8") as fh:
            json.dump(report["items"], fh, ensure_ascii=False, indent=2)


def _trim(detail: dict) -> dict:
    """Keep reports readable: drop huge blobs (raw image meta, OCR boxes)."""
    out = {}
    for k, v in detail.items():
        if k in ("ocr", "geometry"):
            out[k] = v if len(json.dumps(v, default=str)) < 2000 else {"trimmed": True}
        elif isinstance(v, str) and len(v) > 500:
            out[k] = v[:500] + "…"
        else:
            out[k] = v
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Challenge-solving crawler (authorized targets)")
    ap.add_argument("--base-url", default="http://127.0.0.1:8765")
    ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--max-seconds", type=float, default=180.0)
    ap.add_argument("--rate", type=float, default=2.0, help="global requests/sec")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--max-challenge-attempts", type=int, default=4)
    ap.add_argument("--artifacts", default="artifacts")
    ap.add_argument("--results", default="results")
    ap.add_argument("--solver-module", default=None)
    ap.add_argument("--js-solver", choices=["browser", "static"], default="browser")
    args = ap.parse_args(argv)

    cfg = CrawlerConfig(
        base_url=args.base_url,
        max_pages=args.max_pages,
        max_seconds=args.max_seconds,
        rate=args.rate,
        timeout=args.timeout,
        max_challenge_attempts=args.max_challenge_attempts,
        artifacts_dir=args.artifacts,
        results_dir=args.results,
        solver_module=args.solver_module,
        js_solver=args.js_solver,
    )
    crawler = Crawler(cfg)
    report = crawler.run()
    print(json.dumps(report["summary"], indent=2))
    return 0 if not report["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
