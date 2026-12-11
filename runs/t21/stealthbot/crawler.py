"""Stealth crawler orchestration: rate limit, challenge chain, rotation."""
from __future__ import annotations

import json
import random
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

from playwright.sync_api import Browser, BrowserContext, Page, sync_playwright

from .captcha.platform_hook import CaptchaPlatform, build_platform
from .captcha.solver import CaptchaSolver
from .challenges import ChallengeManager, ChallengeResult, log
from .detect import COLLECT_JS, grade_report
from .fingerprints import Fingerprint, FingerprintPool, fingerprint_traits
from .human import HumanGate
from .launcher import LaunchResult, attach_chrome, launch_chrome
from .ratelimit import Backoff, CircuitBreaker, DomainRateLimiter
from .session import ProfileStore
from .stealth import apply_emulation, build_init_script


@dataclass
class CrawlerConfig:
    profiles_root: str = "profiles"
    profile_base: str = "default"
    fingerprint_names: Optional[List[str]] = None
    headless: bool = False
    proxy: Optional[str] = None
    attach_port: Optional[int] = None
    chrome_path: Optional[str] = None
    chrome_user_data: Optional[str] = None
    chrome_profile_directory: Optional[str] = None
    rate_per_minute: float = 8.0
    burst: float = 2.0
    jitter: tuple = (0.15, 0.7)
    max_attempts: int = 3
    rotate_after: int = 3
    human_fallback: bool = True
    human_timeout: float = 300.0
    captcha_platform: str = "none"
    captcha_api_key: Optional[str] = None
    state_import: Optional[str] = None
    save_state: bool = True
    out_dir: str = "artifacts"
    respect_robots: bool = True
    dry_run: bool = False
    navigation_timeout_ms: int = 45000
    challenge_wait_ms: int = 15000
    extra_chrome_args: Optional[List[str]] = None


class StealthBrowser:
    """One Chrome instance / profile / fingerprint."""

    def __init__(self, fp: Fingerprint, user_data_dir: str, cfg: CrawlerConfig):
        self.fp = fp
        self.user_data_dir = user_data_dir
        self.cfg = cfg
        self.launch: Optional[LaunchResult] = None
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self._cdp_sessions: Dict[int, Any] = {}

    def start(self, pw) -> "StealthBrowser":
        if self.cfg.attach_port:
            info = attach_chrome(int(self.cfg.attach_port))
            self.browser = pw.chromium.connect_over_cdp(info["cdp_url"])
            log(f"attached to existing Chrome on :{self.cfg.attach_port}")
        else:
            self.launch = launch_chrome(
                self.fp,
                self.user_data_dir,
                proxy=self.cfg.proxy,
                profile_directory=self.cfg.chrome_profile_directory,
                headless=self.cfg.headless,
                chrome_path=self.cfg.chrome_path,
                extra_args=self.cfg.extra_chrome_args,
            )
            self.browser = pw.chromium.connect_over_cdp(self.launch.cdp_url)
            log(f"launched real Chrome pid={self.launch.proc.pid} cdp={self.launch.cdp_url}")

        self.context = self.browser.contexts[0] if self.browser.contexts else self.browser.new_context()
        self.context.add_init_script(build_init_script(self.fp))

        if self.cfg.state_import:
            try:
                n = ProfileStore(self.cfg.profiles_root).import_state_file(self.context, self.cfg.state_import)
                log(f"imported state {self.cfg.state_import}: {n}")
            except Exception as e:
                log(f"state import failed: {e}")

        # Pages that already existed (attach mode) need the emulation + script.
        for p in self.context.pages:
            try:
                p.add_init_script(build_init_script(self.fp))
                self.apply_page(p)
            except Exception:
                pass
        return self

    def apply_page(self, page: Page) -> Any:
        try:
            cdp = self.context.new_cdp_session(page)
        except Exception:
            cdp = None
        if cdp is not None:
            apply_emulation(cdp, self.fp)
            self._cdp_sessions[id(page)] = cdp
        return cdp

    def new_page(self) -> Page:
        page = self.context.new_page()
        self.apply_page(page)
        page.set_default_navigation_timeout(self.cfg.navigation_timeout_ms)
        return page

    def close(self) -> None:
        try:
            if self.browser:
                self.browser.close()
        except Exception:
            pass
        if self.launch:
            self.launch.close()


class Crawler:
    def __init__(self, cfg: CrawlerConfig, pw):
        self.cfg = cfg
        self.pw = pw
        self.store = ProfileStore(cfg.profiles_root)
        self.pool = FingerprintPool(only=cfg.fingerprint_names, seed=cfg.profile_base)
        self.rate = DomainRateLimiter(
            rate_per_minute=cfg.rate_per_minute,
            burst=cfg.burst,
            jitter=cfg.jitter,
        )
        self.backoff = Backoff(base=2.0, max_delay=120.0, jitter=0.35)
        self.breaker = CircuitBreaker(threshold=cfg.rotate_after, cooldown=30.0)
        self.platform: CaptchaPlatform = build_platform(cfg.captcha_platform, cfg.captcha_api_key)
        self.solver = CaptchaSolver(platform=self.platform)
        self.browser: Optional[StealthBrowser] = None
        self._robots: Dict[str, RobotFileParser] = {}
        self.results: List[Dict[str, Any]] = []
        self._consecutive_failures = 0
        Path(cfg.out_dir).mkdir(parents=True, exist_ok=True)

    # ---- lifecycle -------------------------------------------------------
    @property
    def profile_name(self) -> str:
        return self.store.profile_name_for(self.cfg.profile_base, self.pool.current().id)

    def ensure_browser(self) -> StealthBrowser:
        if self.browser is None:
            paths = self.store.paths(self.profile_name).ensure()
            udd = self.cfg.chrome_user_data or str(paths.user_data_dir)
            self.browser = StealthBrowser(self.pool.current(), udd, self.cfg)
            self.browser.start(self.pw)
        return self.browser

    def rotate(self) -> None:
        old = self.pool.current().id
        if self.browser:
            try:
                if self.cfg.save_state:
                    self.store.export_state(self.browser.context, self.profile_name)
            except Exception:
                pass
            self.browser.close()
            self.browser = None
        self.pool.rotate()
        log(f"fingerprint rotated {old} -> {self.pool.current().id}")
        self.breaker.record_success()
        self._consecutive_failures = 0
        self.backoff.reset()

    def close(self) -> None:
        if self.browser:
            if self.cfg.save_state:
                try:
                    self.store.export_state(self.browser.context, self.profile_name)
                except Exception:
                    pass
            self.browser.close()
            self.browser = None

    # ---- robots ----------------------------------------------------------
    def robots_allowed(self, url: str) -> bool:
        if not self.cfg.respect_robots:
            return True
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return True
        origin = f"{parsed.scheme}://{parsed.netloc}"
        rp = self._robots.get(origin)
        if rp is None:
            rp = RobotFileParser()
            try:
                req = urllib.request.Request(origin + "/robots.txt", headers={"User-Agent": self.pool.current().user_agent})
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(req, timeout=8) as r:
                    rp.parse(r.read().decode("utf-8", "replace").splitlines())
            except Exception:
                rp.allow_all = True
            self._robots[origin] = rp
        try:
            return rp.can_fetch(self.pool.current().user_agent, url)
        except Exception:
            return True

    # ---- single fetch ----------------------------------------------------
    def fetch(self, url: str, save_html: bool = True) -> Dict[str, Any]:
        cfg = self.cfg
        ctx = self.ensure_browser()
        page = ctx.new_page()
        started = time.time()
        result: Dict[str, Any] = {
            "url": url,
            "fingerprint": self.pool.current().id,
            "attempts": 0,
            "challenge": None,
            "status": None,
            "ok": False,
        }
        try:
            for attempt in range(1, cfg.max_attempts + 1):
                result["attempts"] = attempt
                waited = self.rate.acquire(url)
                if waited > 0.5:
                    log(f"rate-limit wait {waited:.1f}s")
                try:
                    resp = page.goto(url, wait_until="domcontentloaded", timeout=cfg.navigation_timeout_ms)
                except Exception as e:
                    result["error"] = f"navigation: {type(e).__name__}: {e}"
                    log(result["error"])
                    if attempt < cfg.max_attempts:
                        self._sleep_backoff()
                        continue
                    break

                status = resp.status if resp else None
                result["status"] = status
                result["final_url"] = page.url
                result["title"] = safe_title(page)

                manager = ChallengeManager(
                    page,
                    self.solver,
                    human=HumanGate(page=page, timeout=cfg.human_timeout) if cfg.human_fallback else self._disabled_human(page),
                    turnstile_timeout=cfg.challenge_wait_ms / 1000.0,
                )
                kind = manager.detect()
                if kind:
                    log(f"challenge detected on {url}: {kind}")
                    if cfg.dry_run:
                        result["challenge"] = {"kind": kind, "solved": False, "source": "dry-run"}
                        result["ok"] = False
                        result["error"] = "dry-run: challenge not solved"
                        break
                    cres: ChallengeResult = manager.handle(kind)
                    result["challenge"] = {
                        "kind": cres.kind, "solved": cres.solved,
                        "source": cres.source, "detail": cres.detail,
                    }
                    if not cres.solved:
                        result["error"] = "challenge unsolved"
                        self._sleep_backoff()
                        if attempt < cfg.max_attempts:
                            continue
                        break
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=8000)
                    except Exception:
                        pass

                # collect a client-side fingerprint report for the run log
                try:
                    report = page.evaluate(COLLECT_JS)
                    grade = grade_report(report)
                    result["self_check"] = {
                        "passed": grade["passed"],
                        "score": grade["score"],
                        "critical_failures": grade["critical_failures"],
                        "webdriver": report.get("webdriver"),
                        "platform": report.get("platform"),
                        "timezone": report.get("timezone"),
                        "language": report.get("language"),
                    }
                except Exception as e:
                    result["self_check"] = {"error": str(e)}

                try:
                    html = page.content()
                except Exception:
                    html = ""
                if save_html:
                    safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in url)[:120]
                    path = Path(cfg.out_dir) / f"{int(started)}_{safe}.html"
                    path.write_text(html, "utf-8")
                    result["html_path"] = str(path)

                final_status = None
                try:
                    if resp:
                        final_status = resp.status
                except Exception:
                    pass
                result["status"] = final_status
                result["ok"] = final_status is not None and 200 <= final_status < 400
                result["elapsed"] = round(time.time() - started, 2)
                break
        finally:
            try:
                page.close()
            except Exception:
                pass

        result.setdefault("elapsed", round(time.time() - started, 2))
        if result.get("ok"):
            self._consecutive_failures = 0
            self.breaker.record_success()
            self.backoff.reset()
        else:
            self._consecutive_failures += 1
            self.breaker.record_failure()
            if self._consecutive_failures >= cfg.rotate_after and not cfg.attach_port:
                log(f"{self._consecutive_failures} consecutive failures -> rotating identity")
                self.rotate()
        self.results.append(result)
        return result

    @staticmethod
    def _disabled_human(page: Page) -> HumanGate:
        return HumanGate(page=page, timeout=0, on_prompt=lambda m: None)

    def _sleep_backoff(self) -> float:
        if self.cfg.dry_run:
            return 0.0
        return self.backoff.sleep_next()

    # ---- batch -----------------------------------------------------------
    def run(self, urls: List[str]) -> List[Dict[str, Any]]:
        for url in urls:
            if not self.robots_allowed(url):
                log(f"robots.txt disallows {url}; skipped")
                self.results.append({"url": url, "ok": False, "error": "robots-disallowed"})
                continue
            try:
                self.fetch(url)
            except Exception as e:
                log(f"fatal for {url}: {type(e).__name__}: {e}")
                self.results.append({"url": url, "ok": False, "error": f"{type(e).__name__}: {e}"})
        self.write_report()
        return self.results

    def write_report(self) -> str:
        path = Path(self.cfg.out_dir) / "crawl_report.json"
        payload = {
            "profile": self.cfg.profile_base,
            "fingerprint_traits": fingerprint_traits(self.pool.current()),
            "results": self.results,
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), "utf-8")
        log(f"report written: {path}")
        return str(path)


def safe_title(page: Page) -> str:
    try:
        return page.title()
    except Exception:
        return ""
