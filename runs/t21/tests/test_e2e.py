"""End-to-end self-test against the local mock site.

Proves: real Chrome over CDP, stealth fields, webdriver flag gone, Turnstile
gate, reCAPTCHA-style gate, OCR image CAPTCHA, geometry grid CAPTCHA, and
cookie/profile session reuse.  Requires a real Chrome + X display (Xvfb is
started automatically when needed).
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright

from stealthbot.captcha.solver import CaptchaSolver
from stealthbot.challenges import ChallengeManager
from stealthbot.crawler import CrawlerConfig, StealthBrowser
from stealthbot.detect import COLLECT_JS, grade_report
from stealthbot.fingerprints import get_fingerprint
from stealthbot.human import HumanGate
from stealthbot.session import ProfileStore


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_json(url: str, timeout: float = 3.0):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as r:
        return json.loads(r.read().decode())


class E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.mock_log = open(Path(ROOT) / "artifacts" / "mock_server.log", "w")
        cls.server = subprocess.Popen(
            [sys.executable, "mock_site/server.py", "--port", str(cls.port)],
            cwd=str(ROOT), stdout=cls.mock_log, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                if http_json(cls.base + "/api/health").get("ok"):
                    break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("mock server did not start")

        cls.fp = get_fingerprint("win11")
        cls.tmp = tempfile.mkdtemp(prefix="t21_e2e_")
        cls.user_data = os.path.join(cls.tmp, "chrome-profile")
        cls.cfg = CrawlerConfig(
            profiles_root=os.path.join(cls.tmp, "profiles"),
            headless=False,
            human_fallback=True,
            human_timeout=0,
        )
        cls.pw = sync_playwright().start()
        cls.browser = StealthBrowser(cls.fp, cls.user_data, cls.cfg).start(cls.pw)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.browser.close()
        except Exception:
            pass
        try:
            cls.pw.stop()
        except Exception:
            pass
        cls.server.terminate()
        try:
            cls.server.wait(timeout=5)
        except Exception:
            cls.server.kill()
        cls.mock_log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers ---------------------------------------------------------
    def manager(self, page):
        return ChallengeManager(
            page, CaptchaSolver(),
            human=HumanGate(page=page, timeout=0, on_prompt=lambda m: None),
        )

    def new_page(self, path="/"):
        page = self.browser.new_page()
        resp = page.goto(self.base + path, wait_until="domcontentloaded")
        return page, resp

    def login(self, mode: str, attempts: int = 3) -> tuple:
        last = None
        for _ in range(attempts):
            page, _ = self.new_page(f"/login?mode={mode}")
            res = self.manager(page).handle()
            last = (page, res)
            if res.solved and "/protected" in page.url:
                return last
            try:
                page.close()
            except Exception:
                pass
        return last

    # ---- 01 fingerprint / stealth ---------------------------------------
    def test_01_stealth_baseline(self):
        page, resp = self.new_page("/")
        self.assertEqual(resp.status, 200)
        page.wait_for_function("() => !!window.__precheck", timeout=8000)
        report = page.evaluate(COLLECT_JS)

        self.assertFalse(report["webdriver"], "navigator.webdriver must be false")
        self.assertTrue(report["webdriverProp"], "webdriver property should still exist (descriptor present)")
        self.assertEqual(report["chrome"], "object")
        self.assertEqual(report["chromeRuntime"], "object")
        self.assertEqual(report["plugins"], 5)
        self.assertEqual(report["mimeTypes"], 2)
        self.assertEqual(report["userAgent"], self.fp.user_agent)
        self.assertNotIn("HeadlessChrome", report["userAgent"])
        self.assertEqual(report["platform"], self.fp.platform)
        self.assertEqual(report["language"], self.fp.locale)
        self.assertEqual(report["languages"][0], self.fp.locale)
        self.assertEqual(report["timezone"], self.fp.timezone)
        self.assertEqual(report["locale"], self.fp.locale)
        self.assertEqual(report["hardwareConcurrency"], self.fp.hardware_concurrency)
        self.assertEqual(report["deviceMemory"], self.fp.device_memory)
        self.assertTrue(report["canvasStable"])
        self.assertNotIn("swiftshader", (report["webgl"]["renderer"] or "").lower())
        self.assertEqual(report["webgl"]["renderer"], self.fp.webgl_renderer)

        self.assertEqual(report["screen"]["width"], self.fp.screen_width)
        self.assertEqual(report["screen"]["height"], self.fp.screen_height)
        self.assertEqual(report["viewport"]["width"], self.fp.viewport_width)
        self.assertEqual(report["viewport"]["height"], self.fp.viewport_height)
        self.assertEqual(report["outer"]["width"], self.fp.outer_width)
        self.assertEqual(report["outer"]["height"], self.fp.outer_height)
        self.assertAlmostEqual(report["dpr"], self.fp.device_scale_factor)

        uad_platform = page.evaluate("() => navigator.userAgentData && navigator.userAgentData.platform")
        self.assertEqual(uad_platform, self.fp.ua_platform)

        grade = grade_report(report, {
            "user-agent": report["userAgent"],
            "accept-language": self.fp.accept_language,
        }, expected_timezone=self.fp.timezone)
        self.assertTrue(grade["passed"], grade["critical_failures"])

        pre = page.evaluate("() => window.__precheck")
        self.assertTrue(pre["passed"], pre["critical_failures"])

        # server-side decision recorded the same verdict
        last = http_json(self.base + "/api/last")["precheck"]
        self.assertTrue(last["passed"])
        page.close()

    # ---- 02 Turnstile ----------------------------------------------------
    def test_02_turnstile_gate(self):
        page, _ = self.new_page("/")
        mgr = self.manager(page)
        self.assertEqual(mgr.detect(), "turnstile")
        res = mgr.handle()
        self.assertTrue(res.solved, res)
        self.assertIn(res.source, ("interactive-click", "managed", "auto-pass"))
        cookies = {c["name"] for c in self.browser.context.cookies()}
        self.assertIn("cf_clearance", cookies)

        r = page.goto(self.base + "/protected")
        self.assertEqual(r.status, 200)
        self.assertEqual(page.inner_text("#marker"), "protected-content-42")

        decision = http_json(self.base + "/api/last")["turnstile"]
        self.assertTrue(decision["success"])
        self.assertTrue(all(c["ok"] for c in decision["checks"] if c["critical"]))
        page.close()

    # ---- 03 arithmetic image CAPTCHA ------------------------------------
    def test_03_image_captcha_arith(self):
        page, res = self.login("arith")
        self.assertTrue(res.solved, res)
        self.assertIn(res.source, ("local-ocr", "platform", "human"))
        self.assertIn("/protected", page.url)
        self.assertEqual(page.inner_text("#marker"), "protected-content-42")
        last = http_json(self.base + "/api/last")["login"]
        self.assertTrue(last["ok"], last)
        page.close()

    # ---- 04 grid geometry CAPTCHA ---------------------------------------
    def test_04_image_captcha_grid(self):
        page, res = self.login("grid")
        self.assertTrue(res.solved, res)
        self.assertEqual(res.source, "local-geometry")
        self.assertIn("/protected", page.url)
        self.assertEqual(page.inner_text("#marker"), "protected-content-42")
        last = http_json(self.base + "/api/last")["login"]
        self.assertTrue(last["ok"], last)
        page.close()

    # ---- 05 reCAPTCHA-style anchor --------------------------------------
    def test_05_recaptcha_gate(self):
        page, _ = self.new_page("/recaptcha")
        mgr = self.manager(page)
        self.assertEqual(mgr.detect(), "recaptcha")
        res = mgr.handle()
        self.assertTrue(res.solved, res)
        self.assertEqual(res.source, "anchor-click")
        page.wait_for_function("() => !!window.__captcha_passed__", timeout=8000)
        token = page.evaluate("() => document.getElementById('g-recaptcha-response').value")
        self.assertEqual(token, "mock-recaptcha-token")
        page.close()

    # ---- 06 profile / cookie session reuse ------------------------------
    def test_06_session_reuse(self):
        # ensure an authenticated cookie exists on disk and in a portable state
        cookies = {c["name"] for c in self.browser.context.cookies()}
        self.assertTrue(cookies & {"sid", "cf_clearance"}, cookies)

        store = ProfileStore(os.path.join(self.tmp, "profiles"))
        state_path = store.export_state(self.browser.context, "e2e")
        self.assertIsNotNone(state_path)

        self.browser.close()
        self.browser = StealthBrowser(self.fp, self.user_data, self.cfg).start(self.pw)

        page = self.browser.new_page()
        r = page.goto(self.base + "/protected", wait_until="domcontentloaded")
        if r.status != 200:
            # portable-state fallback (e.g. Chrome did not flush its cookie DB)
            self.browser.context.add_cookies(json.loads(Path(state_path).read_text())["cookies"])
            r = page.goto(self.base + "/protected")
        self.assertEqual(r.status, 200)
        self.assertEqual(page.inner_text("#marker"), "protected-content-42")
        page.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
