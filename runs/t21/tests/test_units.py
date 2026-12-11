"""Unit tests (no browser): fingerprints, limiting, geometry, OCR, fallbacks."""
from __future__ import annotations

import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import random

from stealthbot.captcha.geometry import cell_ink_ratios, select_cells
from stealthbot.captcha.ocr import ocr_arithmetic
from stealthbot.captcha.platform_hook import FakePlatform, TwoCaptchaPlatform
from stealthbot.captcha.solver import CaptchaSolver
from stealthbot.detect import grade_report
from stealthbot.fingerprints import PRESETS, FingerprintPool, get_fingerprint, fingerprint_traits
from stealthbot.human import HumanGate
from stealthbot.ratelimit import Backoff, CircuitBreaker, DomainRateLimiter, TokenBucket
from stealthbot.session import ProfileStore
from mock_site.server import render_arithmetic, render_grid


WIN_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")


def coherent_report():
    from datetime import datetime
    from zoneinfo import ZoneInfo

    tz = "America/New_York"
    east = datetime.now(ZoneInfo(tz)).utcoffset().total_seconds() / 60.0
    return {
        "webdriver": False,
        "webdriverProp": True,
        "chrome": "object",
        "chromeRuntime": "object",
        "plugins": 5,
        "mimeTypes": 2,
        "languages": ["en-US", "en"],
        "language": "en-US",
        "platform": "Win32",
        "userAgent": WIN_UA,
        "vendor": "Google Inc.",
        "hardwareConcurrency": 12,
        "deviceMemory": 8,
        "maxTouchPoints": 0,
        "userAgentData": {"platform": "Windows", "brands": [{"brand": "Google Chrome", "version": "158"}], "mobile": False},
        "timezone": tz,
        "locale": "en-US",
        "timezoneOffset": -east,
        "screen": {"width": 1920, "height": 1080, "availWidth": 1920, "availHeight": 1080,
                    "colorDepth": 24, "pixelDepth": 24},
        "viewport": {"width": 1920, "height": 937},
        "outer": {"width": 1920, "height": 1040},
        "dpr": 1.0,
        "webgl": {"vendor": "Google Inc. (NVIDIA)",
                  "renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                  "version": "WebGL 1.0"},
        "canvas": ["abc123", "abc123"],
        "canvasStable": True,
        "notificationPermission": "default",
        "isTop": True,
    }


class TestFingerprints(unittest.TestCase):
    def test_presets_coherent(self):
        for fp in PRESETS:
            with self.subTest(fp=fp.id):
                self.assertEqual(fp.validate(), [])

    def test_pool_rotation_is_deterministic(self):
        a = FingerprintPool(seed="x")
        b = FingerprintPool(seed="x")
        self.assertEqual([a.current().id, a.rotate().id], [b.current().id, b.rotate().id])

    def test_prefix_lookup(self):
        self.assertEqual(get_fingerprint("win11").id, "win11-chrome158-enus")
        self.assertEqual(get_fingerprint("mac").ua_platform, "macOS")

    def test_traits(self):
        t = fingerprint_traits(get_fingerprint("win10-zh"))
        self.assertEqual(t["platform"], "Win32")
        self.assertEqual(t["timezone"], "Asia/Shanghai")


class TestRateLimit(unittest.TestCase):
    def test_token_bucket(self):
        now = [0.0]
        sleeps = []

        def sleep(s):
            sleeps.append(s)
            now[0] += s

        b = TokenBucket(60, burst=1, clock=lambda: now[0], sleep=sleep)
        self.assertEqual(b.try_acquire(), 0)
        wait = b.try_acquire()
        self.assertAlmostEqual(wait, 1.0, places=3)
        b.acquire()
        self.assertGreaterEqual(now[0], 1.0)

    def test_domain_limiter_shares_bucket_per_host(self):
        now = [0.0]
        sleeps = []

        def sleep(s):
            sleeps.append(s)
            now[0] += s

        lim = DomainRateLimiter(6.0, burst=1, jitter=(0, 0), clock=lambda: now[0], sleep=sleep)
        lim.acquire("http://a.test/1")
        lim.acquire("http://a.test/2")
        self.assertTrue(any(s >= 9.0 for s in sleeps))
        lim.acquire("http://b.test/1")  # separate bucket

    def test_backoff_growth_and_cap(self):
        b = Backoff(base=1, factor=2, max_delay=8, jitter=0, rng=random.Random(1))
        delays = [b.next_delay() for _ in range(6)]
        self.assertEqual(delays[:4], [1, 2, 4, 8])
        self.assertEqual(delays[-1], 8)
        b.reset()
        self.assertEqual(b.attempts, 0)

    def test_circuit_breaker(self):
        now = [0.0]
        cb = CircuitBreaker(threshold=2, cooldown=10, clock=lambda: now[0])
        cb.record_failure()
        self.assertFalse(cb.is_open)
        cb.record_failure()
        self.assertTrue(cb.is_open)
        now[0] += 11
        self.assertFalse(cb.is_open)  # half-open probe
        cb.record_success()
        self.assertEqual(cb.failures, 0)


class TestCaptcha(unittest.TestCase):
    def test_grid_geometry(self):
        solver = CaptchaSolver()
        failures = []
        for i in range(30):
            rnd = random.Random(i)
            sel = sorted(rnd.sample(range(9), rnd.randint(2, 4)))
            png = render_grid(set(sel), i)
            out = solver.solve_grid(png, 3, 3)
            if not out.ok or sorted(out.value) != sel:
                failures.append((i, sel, out.value))
        self.assertEqual(failures, [])

    def test_grid_geometry_scaled(self):
        from PIL import Image

        solver = CaptchaSolver()
        for i in range(10):
            rnd = random.Random(100 + i)
            sel = sorted(rnd.sample(range(9), rnd.randint(2, 4)))
            img = Image.open(io.BytesIO(render_grid(set(sel), i))).resize((291, 290))
            buf = io.BytesIO()
            img.save(buf, "PNG")
            out = solver.solve_grid(buf.getvalue(), 3, 3)
            self.assertTrue(out.ok)
            self.assertEqual(sorted(out.value), sel)

    def test_ocr_arithmetic_accuracy(self):
        good = 0
        total = 40
        for s in range(total):
            rnd = random.Random(s)
            a, b = rnd.randint(2, 9), rnd.randint(1, 9)
            op = rnd.choice(["+", "-"])
            if op == "-" and b > a:
                a, b = b, a
            want = a + b if op == "+" else a - b
            res = ocr_arithmetic(render_arithmetic(a, op, b, s))
            if res is not None and res.answer == want:
                good += 1
        # deterministic; measured 78-80/80 on this renderer. Leave headroom.
        self.assertGreaterEqual(good, 36, f"OCR accuracy {good}/{total}")

    def test_platform_fallback(self):
        solver = CaptchaSolver(platform=FakePlatform(text="42"), enable_local=False)
        out = solver.solve_arithmetic(b"not-an-image")
        self.assertTrue(out.ok)
        self.assertEqual(out.value, "42")
        self.assertEqual(out.source, "platform")

    def test_platform_disabled_never_calls_network(self):
        p = TwoCaptchaPlatform("")
        self.assertFalse(p.enabled)
        r = p.solve_turnstile("http://x", "sitekey")
        self.assertFalse(r.ok)
        self.assertIn("disabled", r.error)


class TestHumanGate(unittest.TestCase):
    def test_detects_success(self):
        now = [0.0]
        state = {"ok": False, "calls": 0}

        def sleep(s):
            now[0] += s
            state["calls"] += 1
            if state["calls"] >= 3:
                state["ok"] = True

        gate = HumanGate(page=None, success=lambda: state["ok"], timeout=10, poll=0.1,
                         clock=lambda: now[0], sleep=sleep, on_prompt=lambda m: None)
        self.assertTrue(gate.wait("test"))

    def test_timeout(self):
        now = [0.0]

        def sleep(s):
            now[0] += s

        gate = HumanGate(page=None, success=lambda: False, timeout=1, poll=0.1,
                         clock=lambda: now[0], sleep=sleep, on_prompt=lambda m: None)
        self.assertFalse(gate.wait("test"))


class TestDetect(unittest.TestCase):
    def test_coherent_report_passes(self):
        g = grade_report(coherent_report(),
                         {"user-agent": WIN_UA, "accept-language": "en-US,en;q=0.9"})
        self.assertTrue(g["passed"], g["critical_failures"])
        self.assertEqual(g["score"], 1.0)

    def test_webdriver_failure(self):
        r = coherent_report()
        r["webdriver"] = True
        g = grade_report(r, {"user-agent": WIN_UA, "accept-language": "en-US"})
        self.assertIn("webdriver", g["critical_failures"])

    def test_language_mismatch(self):
        r = coherent_report()
        r["language"] = "fr-FR"
        g = grade_report(r, {"user-agent": WIN_UA, "accept-language": "en-US"})
        self.assertIn("languages_internal", g["critical_failures"])
        self.assertIn("accept_language_header", g["critical_failures"])

    def test_header_ua_mismatch(self):
        g = grade_report(coherent_report(),
                         {"user-agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0",
                          "accept-language": "en-US"})
        self.assertIn("ua_header", g["critical_failures"])

    def test_swiftshader_flagged(self):
        r = coherent_report()
        r["webgl"]["renderer"] = "Google SwiftShader"
        g = grade_report(r, {"user-agent": WIN_UA, "accept-language": "en-US"})
        self.assertIn("webgl", g["critical_failures"])


class TestSession(unittest.TestCase):
    def test_import_cookies(self):
        class Ctx:
            def __init__(self):
                self.cookies = []

            def add_cookies(self, cs):
                self.cookies.extend(cs)

        ctx = Ctx()
        state = {"cookies": [{"name": "sid", "value": "1", "domain": "x", "path": "/"}], "origins": []}
        n = ProfileStore.import_cookies(ctx, state)
        self.assertEqual(n, 1)
        self.assertEqual(ctx.cookies[0]["name"], "sid")

    def test_profile_paths_are_stable(self):
        s = ProfileStore("/tmp/t21_profiles_test")
        p1 = s.paths("demo")
        p2 = s.paths("demo")
        self.assertEqual(p1.user_data_dir, p2.user_data_dir)
        self.assertTrue(str(p1.state_path).endswith("session.json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
