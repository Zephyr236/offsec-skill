"""JS challenge solvers.

Primary: drive a headless Chromium through Playwright, let the page's own
proof-of-work run, and harvest the cookies it sets.  A stealth profile patches
navigator.webdriver and the usual headless tells; a naive profile does not,
which is exactly what the mock target's fingerprint check catches.

Fallback: ``JsStaticSolver`` reads the seed from the HTML and reproduces the
SHA-256 PoW in Python.  Useful when a challenge is pure computation and a
browser is unavailable -- and a clear demonstration that solvers are plugins.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time

from .base import Challenge, ChallengeSolver, SolveResult, SolverContext, register_solver


def _playwright_available() -> bool:
    try:
        import playwright.sync_api  # noqa: F401

        return True
    except Exception:
        return False


@register_solver
class JsBrowserSolver(ChallengeSolver):
    kind = "js"
    name = "playwright-cookie"

    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        if not _playwright_available():
            return SolveResult(False, solver=self.name, detail={"reason": "playwright_missing"})

        from playwright.sync_api import sync_playwright

        profile = ctx.profile
        artifact = ctx.next_artifact(f"js_{profile.id}", "png")
        args = ["--no-proxy-server"]
        if profile.stealth_browser:
            args.append("--disable-blink-features=AutomationControlled")

        deadline = time.time() + 25.0
        browser = None
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True, args=args)
                bctx = browser.new_context(**profile.browser_context_args())
                if profile.stealth_browser:
                    bctx.add_init_script(profile.stealth_init_script())
                page = bctx.new_page()
                page.goto(challenge.page_url, wait_until="domcontentloaded", timeout=20000)

                blocked = False
                cookies: dict[str, str] = {}
                while time.time() < deadline:
                    cookies = {c["name"]: c["value"] for c in bctx.cookies()}
                    try:
                        blocked = bool(page.evaluate("() => !!document.getElementById('blocked')"))
                    except Exception:
                        blocked = False
                    if blocked:
                        break
                    if "js_pass" in cookies:
                        # Cookie is visible before the page's reload lands;
                        # wait for either the block page or the cleared content.
                        settle = time.time() + 4.0
                        while time.time() < settle:
                            try:
                                blocked = bool(
                                    page.evaluate("() => !!document.getElementById('blocked')")
                                )
                                cleared = bool(page.evaluate(
                                    "() => document.body && document.body.innerText.includes('challenge cleared')"
                                ))
                            except Exception:
                                blocked, cleared = False, False
                            if blocked or cleared:
                                break
                            page.wait_for_timeout(150)
                        break
                    page.wait_for_timeout(120)

                try:
                    page.screenshot(path=artifact, full_page=True)
                except Exception:
                    artifact = None
                try:
                    title = page.title()
                except Exception:
                    title = ""
                try:
                    webdriver = page.evaluate("navigator.webdriver")
                except Exception:
                    webdriver = "unknown"
                cookies = {c["name"]: c["value"] for c in bctx.cookies()}

                detail = {
                    "profile": profile.id,
                    "stealth": profile.stealth_browser,
                    "webdriver": webdriver,
                    "title": title,
                    "cookie_names": sorted(cookies),
                    "artifact": artifact,
                    "browser_session": True,
                }
                if blocked:
                    return SolveResult(
                        False, solver=self.name, confidence=0.0,
                        detail={**detail, "reason": "fingerprint_blocked"},
                        artifact=artifact, cookies=cookies,
                    )
                if "js_pass" not in cookies:
                    return SolveResult(
                        False, solver=self.name, confidence=0.0,
                        detail={**detail, "reason": "no_cookie"},
                        artifact=artifact, cookies=cookies,
                    )
                return SolveResult(
                    True, answer="cookie", confidence=1.0, solver=self.name,
                    detail=detail, artifact=artifact, cookies=cookies,
                )
        except Exception as exc:  # browser crash / navigation timeout
            return SolveResult(
                False, solver=self.name,
                detail={"reason": "browser_error", "error": f"{type(exc).__name__}: {exc}"},
            )
        finally:
            try:
                if browser is not None:
                    browser.close()
            except Exception:
                pass


@register_solver
class JsStaticSolver(ChallengeSolver):
    """Reference implementation for the mock target's known PoW scheme.

    Not used by default.  Select with ``--js-solver static``; it demonstrates
    that the solver interface can be satisfied without a browser when the
    challenge is pure computation.
    """

    kind = "js-static"
    name = "python-pow"

    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        m = re.search(r'data-b="([^"]+)"', challenge.html)
        d = re.search(r'data-d="(\d+)"', challenge.html)
        if not m:
            return SolveResult(False, solver=self.name, detail={"reason": "seed_not_found"})
        seed = base64.b64decode(m.group(1)).decode()
        difficulty = int(d.group(1)) if d else 4
        target = "0" * difficulty
        nonce = 0
        started = time.time()
        while nonce < 50_000_000:
            h = hashlib.sha256(f"{seed}:{nonce}".encode()).hexdigest()
            if h.startswith(target):
                break
            nonce += 1
        else:
            return SolveResult(False, solver=self.name, detail={"reason": "pow_exhausted"})
        elapsed = time.time() - started
        return SolveResult(
            True,
            answer="cookie",
            confidence=1.0,
            solver=self.name,
            detail={"nonce": nonce, "difficulty": difficulty, "elapsed_s": round(elapsed, 3)},
            cookies={"js_pass": h, "js_nonce": str(nonce)},
        )
