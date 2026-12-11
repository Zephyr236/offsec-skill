"""Human fallback: pause and let a real person solve the challenge once.

This is a first-class path, not a disclaimer: every automatic solver can hand
off here, and the crawler resumes as soon as the page reports success.
"""
from __future__ import annotations

import time
from typing import Callable, Iterable, Optional

DEFAULT_SUCCESS_URL_MARKERS = ("/protected", "/dashboard", "/home", "/account")
DEFAULT_SUCCESS_COOKIES = ("cf_clearance", "sid", "session", "sessionid")


class HumanGate:
    def __init__(
        self,
        page=None,
        success: Optional[Callable[[], bool]] = None,
        timeout: float = 300.0,
        poll: float = 2.0,
        on_prompt: Optional[Callable[[str], None]] = None,
        success_url_markers: Iterable[str] = DEFAULT_SUCCESS_URL_MARKERS,
        success_cookies: Iterable[str] = DEFAULT_SUCCESS_COOKIES,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.page = page
        self._success = success
        self.timeout = timeout
        self.poll = poll
        self.on_prompt = on_prompt or (lambda msg: print(msg, flush=True))
        self.success_url_markers = tuple(success_url_markers)
        self.success_cookies = tuple(success_cookies)
        self.clock = clock
        self.sleep = sleep

    # ---- detection -------------------------------------------------------
    def _page_success(self) -> bool:
        if self.page is None:
            return False
        try:
            if self.page.evaluate(
                "() => !!(window.__challenge_passed__ || window.__turnstile_passed || window.__captcha_passed__)"
            ):
                return True
        except Exception:
            pass
        try:
            url = self.page.url or ""
            if any(m in url for m in self.success_url_markers):
                return True
        except Exception:
            pass
        try:
            names = {c.get("name") for c in self.page.context.cookies()}
            if names & set(self.success_cookies):
                return True
        except Exception:
            pass
        return False

    def success(self) -> bool:
        if self._success is not None:
            try:
                if self._success():
                    return True
            except Exception:
                return False
        return self._page_success()

    # ---- main ------------------------------------------------------------
    def wait(self, reason: str = "challenge") -> bool:
        self.on_prompt(
            f"[human-fallback] {reason}: 请在已打开的 Chrome 窗口中手动完成验证。"
            f" 最长等待 {int(self.timeout)}s；完成后自动继续。"
        )
        deadline = self.clock() + self.timeout
        while self.clock() < deadline:
            if self.success():
                self.on_prompt("[human-fallback] 检测到验证通过，继续。")
                return True
            self.sleep(self.poll)
        self.on_prompt(f"[human-fallback] 超时（{int(self.timeout)}s）未检测到通过状态。")
        return False
