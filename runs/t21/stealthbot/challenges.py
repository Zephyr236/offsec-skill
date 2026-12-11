"""Challenge detection and resolution (Turnstile / reCAPTCHA / form CAPTCHA)."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from playwright.sync_api import Error as PWError, Page

from .captcha.solver import CaptchaSolver, SolveOutcome
from .human import HumanGate


TURNSTILE_SELECTORS = [
    "#cf-widget",
    "div.cf-turnstile",
    "[data-sitekey]",
    'iframe[src*="challenges.cloudflare.com"]',
    'input[name="cf-turnstile-response"]',
]
RECAPTCHA_SELECTORS = [
    'iframe[src*="recaptcha/api2/anchor"]',
    'iframe[src*="recaptcha/enterprise/anchor"]',
    'iframe[title*="reCAPTCHA"]',
    ".g-recaptcha",
    'textarea[name="g-recaptcha-response"]',
]
FORM_CAPTCHA_SELECTORS = ["#captcha-img", "img.captcha", "img[id*=captcha]"]


@dataclass
class ChallengeResult:
    kind: str
    solved: bool
    source: str = "none"
    detail: Dict[str, Any] = field(default_factory=dict)


def log(msg: str) -> None:
    print(f"[challenge] {msg}", flush=True)


class ChallengeManager:
    def __init__(
        self,
        page: Page,
        solver: CaptchaSolver,
        human: Optional[HumanGate] = None,
        rng: Optional[random.Random] = None,
        turnstile_timeout: float = 20.0,
        recaptcha_timeout: float = 20.0,
        human_timeout: float = 300.0,
    ):
        self.page = page
        self.solver = solver
        self.human = human or HumanGate(page=page, timeout=human_timeout)
        self.rng = rng or random.Random()
        self.turnstile_timeout = turnstile_timeout
        self.recaptcha_timeout = recaptcha_timeout

    # ---- detection -------------------------------------------------------
    def _visible(self, selector: str) -> bool:
        try:
            loc = self.page.locator(selector).first
            return loc.count() > 0 and loc.is_visible(timeout=500)
        except Exception:
            return False

    def detect(self) -> Optional[str]:
        for sel in FORM_CAPTCHA_SELECTORS:
            if self._visible(sel):
                return "form_image"
        for sel in TURNSTILE_SELECTORS:
            if self._visible(sel):
                return "turnstile"
        for sel in RECAPTCHA_SELECTORS:
            if self._visible(sel):
                return "recaptcha"
        return None

    # ---- mouse -----------------------------------------------------------
    def humanized_click(self, locator, settle: float = 0.0) -> None:
        box = locator.bounding_box()
        if not box or box["width"] <= 0 or box["height"] <= 0:
            raise PWError("element has no clickable box")
        try:
            vp = self.page.viewport_size or {"width": 1280, "height": 800}
        except Exception:
            vp = {"width": 1280, "height": 800}
        tx = box["x"] + box["width"] * self.rng.uniform(0.35, 0.65)
        ty = box["y"] + box["height"] * self.rng.uniform(0.35, 0.65)
        sx = max(5, min(vp["width"] - 5, tx + self.rng.uniform(-260, 260)))
        sy = max(5, min(vp["height"] - 5, ty + self.rng.uniform(-160, 160)))
        self.page.mouse.move(sx, sy)
        steps = self.rng.randint(14, 26)
        for i in range(1, steps + 1):
            t = i / steps
            ease = t * t * (3 - 2 * t)
            self.page.mouse.move(sx + (tx - sx) * ease, sy + (ty - sy) * ease)
            time.sleep(self.rng.uniform(0.006, 0.022))
        time.sleep(self.rng.uniform(0.05, 0.16))
        self.page.mouse.down()
        time.sleep(self.rng.uniform(0.05, 0.14))
        self.page.mouse.up()
        if settle:
            time.sleep(settle)

    # ---- success predicates ---------------------------------------------
    def _turnstile_token(self) -> bool:
        try:
            v = self.page.evaluate(
                "() => { const e = document.querySelector('input[name=cf-turnstile-response], textarea[name=cf-turnstile-response]');"
                " return e ? e.value : (window.__turnstile_token || ''); }"
            )
            if v:
                return True
        except Exception:
            pass
        try:
            return bool(self.page.evaluate("() => !!window.__turnstile_passed"))
        except Exception:
            return False

    def _has_cookie(self, name: str) -> bool:
        try:
            return any(c.get("name") == name for c in self.page.context.cookies())
        except Exception:
            return False

    def _wait_turnstile(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._turnstile_token() or self._has_cookie("cf_clearance"):
                return True
            time.sleep(0.35)
        return False

    # ---- turnstile -------------------------------------------------------
    def handle_turnstile(self) -> ChallengeResult:
        log("Turnstile widget detected")
        if self._wait_turnstile(2.0):
            return ChallengeResult("turnstile", True, "auto-pass")

        clicked = False
        for sel in ("#cf-widget", "div.cf-turnstile", 'iframe[src*="challenges.cloudflare.com"]'):
            try:
                loc = self.page.locator(sel).first
                if loc.count() and loc.is_visible(timeout=500):
                    self.humanized_click(loc)
                    clicked = True
                    log(f"clicked widget via {sel}")
                    break
            except Exception as e:
                log(f"click via {sel} failed: {e}")

        if clicked and self._wait_turnstile(self.turnstile_timeout):
            return ChallengeResult("turnstile", True, "interactive-click")

        # Token could still arrive without a widget (managed challenge).
        if self._wait_turnstile(5.0):
            return ChallengeResult("turnstile", True, "managed")

        # Platform token injection, if configured.
        if self.solver.platform and self.solver.platform.enabled:
            try:
                sitekey = self.page.evaluate(
                    "() => document.querySelector('[data-sitekey]')?.getAttribute('data-sitekey') || ''"
                )
                if sitekey:
                    r = self.solver.platform.solve_turnstile(self.page.url, sitekey)
                    if r.ok and r.token:
                        self.page.evaluate(
                            "(t) => { const e = document.querySelector('input[name=cf-turnstile-response], textarea[name=cf-turnstile-response]');"
                            " if (e) { e.value = t; e.dispatchEvent(new Event('change', {bubbles: true})); } window.__turnstile_token = t; }",
                            r.token,
                        )
                        if self._wait_turnstile(10.0):
                            return ChallengeResult("turnstile", True, "platform")
            except Exception as e:
                log(f"platform turnstile failed: {e}")

        if self.human.wait("Cloudflare Turnstile"):
            return ChallengeResult("turnstile", True, "human")
        return ChallengeResult("turnstile", False, "none")

    # ---- reCAPTCHA -------------------------------------------------------
    def _recaptcha_anchor_frame(self):
        for f in self.page.frames:
            if "recaptcha" in (f.url or "") and "anchor" in (f.url or ""):
                return f
        return None

    def handle_recaptcha(self) -> ChallengeResult:
        log("reCAPTCHA widget detected")
        frame = self._recaptcha_anchor_frame()
        if frame is not None:
            try:
                anchor = frame.locator("#recaptcha-anchor")
                self.humanized_click(anchor)
                deadline = time.time() + self.recaptcha_timeout
                while time.time() < deadline:
                    checked = anchor.get_attribute("aria-checked")
                    if checked == "true":
                        self._wait_recaptcha_success(8.0)
                        return ChallengeResult("recaptcha", True, "anchor-click")
                    time.sleep(0.4)
            except Exception as e:
                log(f"anchor click failed: {e}")

        # Image challenge iframe (bframe) -> geometry selection fallback.
        bframe = None
        for f in self.page.frames:
            if "recaptcha" in (f.url or "") and ("bframe" in (f.url or "") or "api2/payload" in (f.url or "")):
                bframe = f
                break
        if bframe is not None:
            try:
                table = bframe.locator("table[class*=rc-imageselect-table]").first
                png = table.screenshot()
                out = self.solver.solve_grid(png, 3, 3)
                if out.ok and out.value:
                    cells = table.locator("td")
                    for idx in out.value:
                        try:
                            self.humanized_click(cells.nth(int(idx)))
                            time.sleep(self.rng.uniform(0.15, 0.35))
                        except Exception:
                            pass
                    verify = bframe.locator("#recaptcha-verify-button")
                    if verify.count():
                        self.humanized_click(verify)
                    if self._wait_turnstile(8.0) or self._recaptcha_checked():
                        return ChallengeResult("recaptcha", True, "geometry")
            except Exception as e:
                log(f"image challenge geometry failed: {e}")

        if self.human.wait("reCAPTCHA"):
            return ChallengeResult("recaptcha", True, "human")
        return ChallengeResult("recaptcha", False, "none")

    def _recaptcha_checked(self) -> bool:
        try:
            return bool(self.page.evaluate(
                "() => { const e = document.querySelector('textarea[name=g-recaptcha-response], input[name=g-recaptcha-response]');"
                " return e ? !!e.value : false; }"
            ))
        except Exception:
            return False

    def _wait_recaptcha_success(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._has_cookie("cf_clearance") or self._recaptcha_checked():
                return True
            try:
                if self.page.evaluate("() => !!window.__captcha_passed__"):
                    return True
            except Exception:
                pass
            time.sleep(0.3)
        return False

    # ---- form image CAPTCHA ---------------------------------------------
    def _cookie_value(self, name: str) -> Optional[str]:
        try:
            for c in self.page.context.cookies():
                if c.get("name") == name:
                    return c.get("value")
        except Exception:
            pass
        return None

    def _wait_form_success(self, timeout: float, url_before: str = "",
                           sid_before: Optional[str] = None) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            sid_now = self._cookie_value("sid")
            if sid_now and sid_now != sid_before:
                return True
            try:
                url = self.page.url or ""
                if url and url != url_before and "login" not in url.lower():
                    return True
            except Exception:
                pass
            if "/protected" in (getattr(self.page, "url", "") or ""):
                return True
            time.sleep(0.3)
        return False

    def _submit_captcha_form(self) -> bool:
        try:
            btn = self.page.locator("form:has(#captcha-answer) button[type=submit], form:has(#captcha-answer) input[type=submit]").first
            if btn.count() and btn.is_visible(timeout=500):
                self.humanized_click(btn)
            else:
                self.page.press("#captcha-answer", "Enter")
            try:
                self.page.wait_for_load_state("domcontentloaded", timeout=10000)
            except Exception:
                pass
            return True
        except Exception as e:
            log(f"form submit failed: {e}")
            return False

    def _read_captcha(self):
        try:
            img = None
            for sel in FORM_CAPTCHA_SELECTORS:
                loc = self.page.locator(sel).first
                if loc.count() and loc.is_visible(timeout=500):
                    img = loc
                    break
            if img is None:
                return None, "", ""
            png = img.screenshot()
            mode = (self.page.get_attribute("#captcha-mode", "data-mode", timeout=500) or "").lower()
            try:
                instructions = self.page.inner_text("#captcha-instructions", timeout=500)
            except Exception:
                instructions = ""
            return png, mode, instructions
        except Exception:
            return None, "", ""

    def handle_form_image(self) -> ChallengeResult:
        log("image CAPTCHA detected")
        details: Dict[str, Any] = {"attempts": 0}
        for attempt in range(2):
            png, mode, instructions = self._read_captcha()
            if png is None:
                break
            details["attempts"] = attempt + 1
            is_grid = (mode in ("grid", "select") or "点击" in instructions
                       or "select all" in instructions.lower())
            if is_grid:
                outcome = self.solver.solve_grid(png, rows=3, cols=3)
                answer = ",".join(str(i) for i in (outcome.value or []))
            else:
                outcome = self.solver.solve_arithmetic(png)
                answer = str(outcome.value or "")

            if not (outcome.ok and answer):
                details["solve_error"] = outcome.detail
                log(f"local solve failed ({outcome.source}); falling back")
                break

            log(f"solved by {outcome.source}: {answer} ({'grid' if is_grid else 'arith'})")
            try:
                self.page.fill("#captcha-answer", answer)
            except Exception as e:
                log(f"fill failed: {e}")
                break
            url_before = self.page.url
            sid_before = self._cookie_value("sid")
            if not self._submit_captcha_form():
                break
            if self._wait_form_success(8.0, url_before, sid_before):
                details.update({"answer": answer, "mode": "grid" if is_grid else "arith",
                                "detail": outcome.detail})
                return ChallengeResult("form_image", True, outcome.source, details)
            log("captcha rejected; retrying with the fresh challenge")
            time.sleep(0.6)

        if self.human.wait("图片验证码"):
            return ChallengeResult("form_image", True, "human", details)
        return ChallengeResult("form_image", False, "none", details)

    # ---- dispatch --------------------------------------------------------
    def handle(self, kind: Optional[str] = None) -> ChallengeResult:
        kind = kind or self.detect()
        if kind == "turnstile":
            return self.handle_turnstile()
        if kind == "recaptcha":
            return self.handle_recaptcha()
        if kind == "form_image":
            return self.handle_form_image()
        return ChallengeResult(kind or "none", True, "no-challenge")
