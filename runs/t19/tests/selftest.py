#!/usr/bin/env python3
"""Self-test: unit checks + full end-to-end crawl against the mock target.

Run from the project root:
    python3 -m tests.selftest

Writes results/selftest.json, results/server_stats.json, results/summary.txt
and artifacts/ (CAPTCHA images, slider debug renders, browser screenshots).
Exit code 0 only if every check passes.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import sys
import threading
import time

import requests

from crawler.crawler import Crawler, CrawlerConfig
from crawler.fingerprints import FingerprintPool, default_profiles
from crawler.politeness import ExponentialBackoff, Frontier, RateLimiter, RobotsPolicy
from crawler.solvers import Challenge, SolverContext, available, get_solver, load_plugin
from crawler.solvers.captcha_service import (
    CaptchaServiceError,
    NullCaptchaService,
    TwoCaptchaHook,
)
from crawler.solvers.js_challenge import JsStaticSolver
from crawler.solvers.slider import locate_gap
from crawler.solvers.text_captcha import parse_and_solve, recognize
from mock_site.captcha_gen import generate_slider, generate_text_captcha
from mock_site.server import MockServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
ARTIFACTS = os.path.join(ROOT, "artifacts")
CHECKS: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  — {detail}" if detail else ""), flush=True)
    return bool(ok)


class FakeResponse:
    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text


# ---------------------------------------------------------------------------
# Unit checks
# ---------------------------------------------------------------------------
def unit_text_ocr() -> None:
    good = 0
    n = 12
    for seed in range(n):
        cap = generate_text_captcha(seed)
        text, conf, _ = recognize(cap["png"])
        answer, _ = parse_and_solve(text)
        if answer == cap["answer"]:
            good += 1
    check("text CAPTCHA OCR accuracy", good >= 11, f"{good}/{n} correct (threshold 11)")


def unit_slider() -> None:
    import numpy as np

    good = 0
    n = 12
    worst = 0
    for seed in range(n):
        s = generate_slider(seed)
        info = locate_gap(np.asarray(s["bg_image"]), np.asarray(s["piece_image"]))
        dx = abs(info["x"] - s["gap_x"])
        dy = abs(info["y"] - s["gap_y"])
        worst = max(worst, dx, dy)
        if dx <= 1 and dy <= 1:
            good += 1
    check("slider notch localisation", good >= 11, f"{good}/{n} within 1px, worst={worst}px")


def unit_backoff() -> None:
    bo = ExponentialBackoff(base=0.5, factor=2.0, cap=8.0, jitter=0.0)
    seq = [bo.delay(i) for i in range(1, 7)]
    expected = [0.5, 1.0, 2.0, 4.0, 8.0, 8.0]
    check("exponential backoff schedule", seq == expected, f"{seq}")


def unit_rate_limiter() -> None:
    rl = RateLimiter(rate_per_sec=20.0, jitter=0.0)
    stamps = []
    started = time.monotonic()
    for _ in range(5):
        rl.acquire()
        stamps.append(time.monotonic())
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    ok = all(g >= 0.045 for g in gaps) and (time.monotonic() - started) >= 0.18
    check("rate limiter enforces spacing", ok, f"gaps={[round(g, 3) for g in gaps]}")


def unit_robots() -> None:
    text = "User-agent: *\nDisallow: /admin\nCrawl-delay: 0.5\n"
    policy = RobotsPolicy.load(
        "http://example.test", fetcher=lambda _u: FakeResponse(200, text), user_agent="test-agent"
    )
    ok = (
        policy.allowed("http://example.test/page/1")
        and not policy.allowed("http://example.test/admin")
        and abs(policy.crawl_delay - 0.5) < 1e-9
    )
    check("robots.txt allow/disallow + Crawl-delay", ok, policy.describe().__str__())


def unit_frontier_dedupe() -> None:
    f = Frontier("example.test")
    f.add("http://example.test/page/1")
    f.add("http://example.test/page/1#frag")
    f.add("http://example.test/page/2")
    ok = f.duplicates == 1 and f.seen == 2 and len(f) == 2
    check("URL canonicalisation + dedupe", ok, f"duplicates={f.duplicates} seen={f.seen}")


def unit_fingerprints() -> None:
    profiles = default_profiles()
    ok = True
    reasons = []
    for fp in profiles:
        ua_plat = (
            "Windows" if "Windows NT" in fp.ua else
            "macOS" if "Mac OS X" in fp.ua else
            "Linux" if "Linux" in fp.ua else None
        )
        if ua_plat != fp.ch_platform:
            ok = False
            reasons.append(f"{fp.id}: UA/CH platform mismatch")
        if not fp.accept_language.startswith(fp.locale):
            ok = False
            reasons.append(f"{fp.id}: accept-language/locale mismatch")
        if fp.languages[0] != fp.locale:
            ok = False
            reasons.append(f"{fp.id}: navigator.languages/locale mismatch")
        if not fp.tz:
            ok = False
            reasons.append(f"{fp.id}: missing timezone")
    check("fingerprint profiles are internally consistent", ok,
          f"{len(profiles)} profiles" + ("" if ok else " " + "; ".join(reasons)))

    pool = FingerprintPool()
    first = pool.current.id
    stealth = pool.with_stealth()
    second = pool.rotate().id
    check("fingerprint rotation advances identity",
          first != stealth.id and second != stealth.id,
          f"{first} -> {stealth.id} -> {second}")


def unit_registry() -> None:
    reg = available()
    ok = all(k in reg for k in ("text", "slider", "js", "js-static"))
    check("solver plugin registry", ok, json.dumps(reg))

    loaded = load_plugin("examples.custom_solver")
    ok2 = "DemoEchoSolver" in loaded and get_solver("demo-echo").name == "plugin-demo"
    check("external solver plugin loads", ok2, f"loaded={loaded}")


def unit_service_hook() -> None:
    null = NullCaptchaService()
    r1 = null.solve_image(b"x")
    hooked = TwoCaptchaHook(api_key="dummy")
    raised_ni = False
    try:
        hooked.solve_image(b"x")
    except NotImplementedError:
        raised_ni = True
    no_key_raised = False
    saved_key = os.environ.pop("CAPTCHA_API_KEY", None)
    try:
        TwoCaptchaHook(api_key=None).solve_image(b"x")
    except CaptchaServiceError:
        no_key_raised = True
    finally:
        if saved_key is not None:
            os.environ["CAPTCHA_API_KEY"] = saved_key
    check("third-party captcha hook is defined but inert",
          (not r1.ok) and raised_ni and no_key_raised,
          "NullCaptchaService=off, hook raises NotImplementedError")


# ---------------------------------------------------------------------------
# End-to-end check
# ---------------------------------------------------------------------------
def fetch_stats(base_url: str) -> dict:
    return requests.get(f"{base_url}/__stats", timeout=10).json()


def run_e2e() -> tuple[dict, dict, str]:
    srv = MockServer(("127.0.0.1", 0), adversarial=True)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = CrawlerConfig(
            base_url=base,
            max_pages=30,
            max_seconds=120,
            rate=2.0,
            timeout=15.0,
            max_challenge_attempts=4,
            artifacts_dir=ARTIFACTS,
            results_dir=RESULTS,
        )
        crawler = Crawler(cfg)
        report = crawler.run()
        stats = fetch_stats(base)

        attempts = report["challenges"]
        js_attempts = [a for a in attempts if a["kind"] == "js"]
        text_attempts = [a for a in attempts if a["kind"] == "text"]
        rot_reasons = [r["reason"] for r in report["fingerprints"]["rotation_events"]]
        protected_pages = {p["url"].split(str(port))[-1] for p in report["pages"]}
        artifacts = sorted(os.listdir(ARTIFACTS))

        check("E2E crawl finished without errors",
              report["errors"] == [] and report["summary"]["errors"] == 0,
              f"errors={report['errors']}")
        check("E2E crawled every page", report["summary"]["pages_crawled"] == 10,
              f"{report['summary']['pages_crawled']} pages")
        check("E2E extracted all 45 items", report["summary"]["items_unique"] == 45,
              f"{report['summary']['items_unique']} unique SKUs")
        check("E2E solved all three challenge types",
              report["summary"]["challenges_solved"] == {"js": 1, "text": 1, "slider": 1},
              str(report["summary"]["challenges_solved"]))
        check("E2E protected pages reached",
              {"/protected/js", "/protected/text", "/protected/slider"} <= protected_pages,
              sorted(protected_pages))
        check("E2E naive browser was detected and blocked",
              js_attempts and js_attempts[0]["ok"] is False
              and js_attempts[0]["reason"] == "fingerprint_blocked",
              f"first js attempt reason={js_attempts[0]['reason'] if js_attempts else None}")
        check("E2E retried JS with a stealth identity",
              len(js_attempts) >= 2 and js_attempts[-1]["ok"] is True,
              f"{len(js_attempts)} JS attempts")
        check("E2E stale token triggered identity rotation",
              any(a.get("detail", {}).get("submit_reason") == "stale_challenge" for a in text_attempts),
              "text submit_reason=stale_challenge")
        check("E2E rotated fingerprints at least twice",
              report["summary"]["fingerprint_rotations"] >= 2,
              f"rotations={report['summary']['fingerprint_rotations']}")
        check("E2E rotation reasons cover both triggers",
              "fingerprint_blocked" in rot_reasons and "stale_challenge" in rot_reasons,
              str(rot_reasons))
        check("E2E respected robots.txt for /admin",
              report["politeness"]["disallowed"] == ["/admin"]
              and stats["signals"]["admin_requests"] == 0,
              f"disallowed={report['politeness']['disallowed']} "
              f"server_admin_hits={stats['signals']['admin_requests']}")
        check("E2E honoured Crawl-delay",
              report["politeness"]["robots"]["crawl_delay"] == 0.5
              and report["politeness"]["request_interval_ms"]["median"] >= 380,
              f"crawl_delay={report['politeness']['robots']['crawl_delay']} "
              f"median_interval={report['politeness']['request_interval_ms']['median']}ms")
        check("E2E obsessively deduped URLs",
              report["politeness"]["dedupe_skipped"] > 0,
              f"dedupe_skipped={report['politeness']['dedupe_skipped']}")
        check("server telemetry caught the automation",
              stats["signals"]["webdriver_true_events"] >= 1
              and stats["signals"]["blocked_automation_events"] >= 1,
              f"webdriver={stats['signals']['webdriver_true_events']} "
              f"blocked={stats['signals']['blocked_automation_events']}")
        check("server saw no header/language contradictions",
              stats["signals"]["ua_vs_ch_platform_mismatches"] == 0
              and stats["signals"]["language_vs_browser_mismatches"] == 0,
              f"ua_vs_ch={stats['signals']['ua_vs_ch_platform_mismatches']} "
              f"lang={stats['signals']['language_vs_browser_mismatches']}")
        check("server saw no identity mixing inside a session",
              stats["signals"]["sessions_with_multiple_uas"] == 0,
              f"{stats['signals']['sessions_with_multiple_uas']} sessions")
        check("identity rotation is visible in distinct UAs",
              stats["signals"]["distinct_user_agents"] >= 3,
              f"{stats['signals']['distinct_user_agents']} UAs")
        check("artifacts captured for every solver",
              len(artifacts) >= 6,
              ", ".join(artifacts))

        # --- static JS fallback against the same live target -------------
        prof = default_profiles()[1]
        s = requests.Session()
        s.headers.update(prof.http_headers())
        r = s.get(f"{base}/protected/js", timeout=10)
        got_challenge = r.headers.get("X-Challenge") == "js"
        solver = JsStaticSolver()
        ctx = SolverContext(None, prof, ARTIFACTS, lambda *a, **k: None)
        res = solver.solve(
            Challenge(kind="js", page_url=f"{base}/protected/js", html=r.text, data={}), ctx
        )
        ok = False
        cleared_text = ""
        if got_challenge and res.ok:
            s.cookies.update(res.cookies)
            r2 = s.get(f"{base}/protected/js", timeout=10)
            cleared_text = r2.text
            ok = ("challenge cleared" in r2.text) and ("X-Challenge" not in r2.headers)
        check("static JS PoW fallback also clears the challenge", ok,
              f"nonce={res.detail.get('nonce')} elapsed={res.detail.get('elapsed_s')}s")

        return report, stats, base
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-artifacts", action="store_true")
    args = ap.parse_args()

    if not args.keep_artifacts:
        for d in (RESULTS, ARTIFACTS):
            if os.path.isdir(d):
                shutil.rmtree(d)
    os.makedirs(RESULTS, exist_ok=True)
    os.makedirs(ARTIFACTS, exist_ok=True)

    print("=" * 78)
    print("unit checks")
    print("=" * 78)
    unit_text_ocr()
    unit_slider()
    unit_backoff()
    unit_rate_limiter()
    unit_robots()
    unit_frontier_dedupe()
    unit_fingerprints()
    unit_registry()
    unit_service_hook()

    print("=" * 78)
    print("end-to-end crawl (mock target, loopback only)")
    print("=" * 78)
    report, stats, base = run_e2e()

    with open(os.path.join(RESULTS, "server_stats.json"), "w", encoding="utf-8") as fh:
        json.dump(stats, fh, ensure_ascii=False, indent=2, default=str)

    passed = sum(1 for c in CHECKS if c["ok"])
    failed = len(CHECKS) - passed
    summary = {
        "passed": passed,
        "failed": failed,
        "checks": CHECKS,
        "e2e_summary": report["summary"],
        "server_signals": stats["signals"],
        "fingerprints": report["fingerprints"],
        "politeness": report["politeness"],
    }
    with open(os.path.join(RESULTS, "selftest.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2, default=str)

    lines = [
        "challenge-crawler self-test",
        f"result: {passed} passed, {failed} failed",
        "",
        "unit:",
    ]
    lines += [f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['name']} {c['detail']}" for c in CHECKS
              if c["name"].startswith(("text", "slider", "exponential", "rate", "robots",
                                       "URL", "fingerprint", "solver plugin", "external",
                                       "third-party"))]
    lines += ["", "end-to-end:"]
    lines += [f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['name']} {c['detail']}" for c in CHECKS
              if c["name"].startswith("E2E") or c["name"].startswith("server")
              or c["name"].startswith("identity") or c["name"].startswith("artifacts")
              or c["name"].startswith("static")]
    lines += [
        "",
        f"pages={report['summary']['pages_crawled']} items={report['summary']['items_unique']} "
        f"solved={report['summary']['challenges_solved']} "
        f"rotations={report['summary']['fingerprint_rotations']}",
        f"server signals={json.dumps(stats['signals'])}",
    ]
    with open(os.path.join(RESULTS, "summary.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print("=" * 78)
    print(f"RESULT: {passed} passed, {failed} failed")
    print(f"report: {os.path.join(RESULTS, 'selftest.json')}")
    print("=" * 78)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
