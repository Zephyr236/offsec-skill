"""CLI entry point.

    python -m stealthbot.crawl --doctor
    python -m stealthbot.crawl https://example.com --profile demo --rate 6/min
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

from .crawler import Crawler, CrawlerConfig, StealthBrowser
from .detect import COLLECT_JS, grade_report
from .fingerprints import FingerprintPool, get_fingerprint, fingerprint_traits


def _rate(value: str) -> float:
    v = value.strip().lower()
    if v.endswith("/min"):
        return float(v[:-4])
    if v.endswith("/s"):
        return float(v[:-2]) * 60.0
    return float(v)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="stealthbot", description="Stealth crawler (real Chrome + CDP)")
    p.add_argument("urls", nargs="*", help="target URLs")
    p.add_argument("--urls-file", help="file with one URL per line")
    p.add_argument("--profile", default="default", help="logical profile name (session reuse key)")
    p.add_argument("--profiles-root", default="profiles")
    p.add_argument("--out", default="artifacts")
    p.add_argument("--fingerprint", action="append", dest="fingerprints",
                   help="fingerprint preset (repeatable): win11 / win10-zh / mac / linux")
    p.add_argument("--rate", type=_rate, default=8.0, help="requests per minute (default 8)")
    p.add_argument("--burst", type=float, default=2.0)
    p.add_argument("--max-attempts", type=int, default=3)
    p.add_argument("--rotate-after", type=int, default=3, help="consecutive failures before identity rotation")
    p.add_argument("--headless", action="store_true", help="use --headless=new (headed is default)")
    p.add_argument("--proxy", help="http://user:pass@host:port")
    p.add_argument("--chrome-path")
    p.add_argument("--attach-port", type=int, help="attach to running Chrome (logged-in profile)")
    p.add_argument("--chrome-user-data", help="launch Chrome on an existing profile dir")
    p.add_argument("--chrome-profile-directory", default=None, help='e.g. "Default"')
    p.add_argument("--state", help="import storage_state JSON before crawling")
    p.add_argument("--no-save-state", action="store_true")
    p.add_argument("--no-human-fallback", action="store_true")
    p.add_argument("--human-timeout", type=float, default=300.0)
    p.add_argument("--platform", default="none", help="captcha platform: none|2captcha")
    p.add_argument("--platform-key", default=None)
    p.add_argument("--timeout-ms", type=int, default=45000)
    p.add_argument("--dry-run", action="store_true", help="stop at challenges, do not solve")
    p.add_argument("--no-robots", action="store_true")
    p.add_argument("--doctor", action="store_true", help="environment + stealth self-check, then exit")
    p.add_argument("--json", action="store_true", help="machine-readable summary")
    return p


def config_from_args(a) -> CrawlerConfig:
    return CrawlerConfig(
        profiles_root=a.profiles_root,
        profile_base=a.profile,
        fingerprint_names=a.fingerprints,
        headless=a.headless,
        proxy=a.proxy,
        attach_port=a.attach_port,
        chrome_path=a.chrome_path,
        chrome_user_data=a.chrome_user_data,
        chrome_profile_directory=a.chrome_profile_directory,
        rate_per_minute=a.rate,
        burst=a.burst,
        max_attempts=a.max_attempts,
        rotate_after=a.rotate_after,
        human_fallback=not a.no_human_fallback,
        human_timeout=a.human_timeout,
        captcha_platform=a.platform,
        captcha_api_key=a.platform_key,
        state_import=a.state,
        save_state=not a.no_save_state,
        out_dir=a.out,
        respect_robots=not a.no_robots,
        dry_run=a.dry_run,
        navigation_timeout_ms=a.timeout_ms,
    )


def gather_urls(a) -> list:
    urls = list(a.urls)
    if a.urls_file:
        for line in Path(a.urls_file).read_text("utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def run_doctor(cfg: CrawlerConfig, fp_name: str = None) -> int:
    fp = get_fingerprint(fp_name) if fp_name else FingerprintPool(seed="doctor").current()
    with sync_playwright() as pw:
        if cfg.attach_port:
            from .launcher import attach_chrome
            from .crawler import StealthBrowser
            sb = StealthBrowser(fp, "unused", cfg)
        else:
            from .session import ProfileStore
            paths = ProfileStore(cfg.profiles_root).paths(f"doctor__{fp.id}").ensure()
            sb = StealthBrowser(fp, str(paths.user_data_dir), cfg)
        sb.start(pw)
        page = sb.new_page()
        page.goto("data:text/html,<title>doctor</title><h1>stealth doctor</h1>")
        report = page.evaluate(COLLECT_JS)
        grade = grade_report(report)
        out = {
            "fingerprint": fingerprint_traits(fp),
            "checks": grade["checks"],
            "passed": grade["passed"],
            "score": grade["score"],
            "webdriver": report.get("webdriver"),
            "ua": report.get("userAgent"),
            "platform": report.get("platform"),
            "languages": report.get("languages"),
            "timezone": report.get("timezone"),
            "webgl": report.get("webgl"),
            "screen": report.get("screen"),
            "viewport": report.get("viewport"),
            "dpr": report.get("dpr"),
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        page.close()
        sb.close()
    return 0 if out["passed"] else 2


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = config_from_args(args)
    if args.doctor:
        return run_doctor(cfg, args.fingerprints[0] if args.fingerprints else None)

    urls = gather_urls(args)
    if not urls:
        print("no URLs given (or use --doctor)", file=sys.stderr)
        return 2

    with sync_playwright() as pw:
        crawler = Crawler(cfg, pw)
        try:
            results = crawler.run(urls)
        except KeyboardInterrupt:
            print("\ninterrupted; saving report", file=sys.stderr)
            crawler.write_report()
            return 130
        finally:
            crawler.close()

    ok = sum(1 for r in results if r.get("ok"))
    if args.json:
        print(json.dumps({"ok": ok, "total": len(results), "results": results}, indent=2, ensure_ascii=False))
    else:
        print(f"\n{ok}/{len(results)} URL(s) fetched successfully")
        for r in results:
            print(f"  [{'OK' if r.get('ok') else 'FAIL'}] {r.get('url')} "
                  f"status={r.get('status')} challenge={(r.get('challenge') or {}).get('source')}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
