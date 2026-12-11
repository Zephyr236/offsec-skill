"""Fingerprint collection (in-page) and coherence grading (server-side)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

COLLECT_JS = r"""
(() => {
  const safe = (fn, d = null) => { try { return fn(); } catch (e) { return d; } };
  const hash = (s) => {
    let h = 5381;
    for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
    return (h >>> 0).toString(16);
  };
  const draw = () => {
    const c = document.createElement('canvas');
    c.width = 240; c.height = 70;
    const x = c.getContext('2d');
    x.fillStyle = '#f8f8f8'; x.fillRect(0, 0, 240, 70);
    x.fillStyle = '#1a3d7c'; x.font = '18px "DejaVu Sans"';
    x.fillText('Cwm fjordbank glyphs vext quiz', 6, 26);
    x.fillStyle = 'rgba(200,60,40,0.7)';
    x.beginPath(); x.arc(40, 50, 14, 0, Math.PI * 2); x.fill();
    x.fillStyle = '#2e8b57'; x.fillRect(80, 38, 120, 18);
    return c;
  };
  const canvasHash = () => safe(() => {
    const c = draw();
    return hash(c.toDataURL());
  }, null);
  const gl = () => safe(() => {
    const c = document.createElement('canvas');
    const ctx = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (!ctx) return { vendor: null, renderer: null, version: null };
    const dbg = ctx.getExtension('WEBGL_debug_renderer_info');
    const uv = dbg ? dbg.UNMASKED_VENDOR_WEBGL : 37445;
    const ur = dbg ? dbg.UNMASKED_RENDERER_WEBGL : 37446;
    return {
      vendor: ctx.getParameter(uv),
      renderer: ctx.getParameter(ur),
      version: ctx.getParameter(ctx.VERSION),
    };
  }, { vendor: null, renderer: null, version: null });

  const wd = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
  const h1 = canvasHash();
  const h2 = canvasHash();
  const tz = safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone, null);
  const loc = safe(() => Intl.DateTimeFormat().resolvedOptions().locale, null);
  const uad = safe(() => navigator.userAgentData ? {
    brands: navigator.userAgentData.brands,
    platform: navigator.userAgentData.platform,
    mobile: navigator.userAgentData.mobile,
  } : null, null);

  return {
    webdriver: safe(() => navigator.webdriver),
    webdriverProp: !!wd,
    webdriverGetter: wd ? String(wd.get) : null,
    chrome: safe(() => typeof window.chrome),
    chromeRuntime: safe(() => typeof window.chrome?.runtime),
    chromeKeys: safe(() => Object.keys(window.chrome || {}), []),
    plugins: safe(() => navigator.plugins.length, -1),
    pluginNames: safe(() => Array.from(navigator.plugins).map(p => p.name), []),
    mimeTypes: safe(() => navigator.mimeTypes.length, -1),
    languages: safe(() => Array.from(navigator.languages), []),
    language: safe(() => navigator.language),
    platform: safe(() => navigator.platform),
    userAgent: safe(() => navigator.userAgent),
    vendor: safe(() => navigator.vendor),
    hardwareConcurrency: safe(() => navigator.hardwareConcurrency),
    deviceMemory: safe(() => navigator.deviceMemory),
    maxTouchPoints: safe(() => navigator.maxTouchPoints),
    userAgentData: uad,
    timezone: tz,
    locale: loc,
    timezoneOffset: safe(() => new Date().getTimezoneOffset()),
    screen: safe(() => ({
      width: screen.width, height: screen.height,
      availWidth: screen.availWidth, availHeight: screen.availHeight,
      colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth,
    })),
    viewport: safe(() => ({ width: innerWidth, height: innerHeight })),
    outer: safe(() => ({ width: outerWidth, height: outerHeight })),
    dpr: safe(() => devicePixelRatio),
    webgl: gl(),
    canvas: [h1, h2],
    canvasStable: !!h1 && h1 === h2,
    notificationPermission: safe(() => Notification.permission, null),
    hasChromeCsi: safe(() => typeof window.chrome?.csi === 'function', false),
    isTop: safe(() => window.top === window.self, true),
  };
})()
"""

UA_FAMILY_PLATFORM = {
    "Windows": {"Win32", "Win64", "Windows"},
    "macOS": {"MacIntel", "Macintosh"},
    "Linux": {"Linux x86_64", "Linux i686", "Linux armv7l", "Linux aarch64", "Linux"},
}


def ua_family(ua: str) -> Optional[str]:
    if not ua:
        return None
    if "Windows NT" in ua:
        return "Windows"
    if "Macintosh" in ua or "Mac OS X" in ua:
        return "macOS"
    if "X11; Linux" in ua or "Linux x86_64" in ua:
        return "Linux"
    if "CrOS" in ua:
        return "ChromeOS"
    return None


def platform_matches_ua(platform: str, ua: str) -> bool:
    fam = ua_family(ua)
    if not fam:
        return False
    expected = UA_FAMILY_PLATFORM.get(fam)
    if fam == "ChromeOS":
        return platform.startswith("Linux")
    return platform in (expected or set())


def _check(cid: str, ok: bool, detail: str = "", critical: bool = True) -> Dict[str, Any]:
    return {"id": cid, "ok": bool(ok), "detail": detail, "critical": critical}


def grade_report(
    report: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    expected_timezone: Optional[str] = None,
) -> Dict[str, Any]:
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    checks: List[Dict[str, Any]] = []
    if not report:
        return {"passed": False, "score": 0, "checks": [_check("report", False, "empty report")]}

    ua = report.get("userAgent") or ""
    hdr_ua = headers.get("user-agent")
    lang = report.get("language") or ""
    langs = report.get("languages") or []
    platform = report.get("platform") or ""
    tz = report.get("timezone") or ""
    locale = report.get("locale") or ""

    checks.append(_check("webdriver", report.get("webdriver") is not True,
                         f"navigator.webdriver={report.get('webdriver')!r}"))
    checks.append(_check("headless_ua", "HeadlessChrome" not in ua, ua[:80]))
    m = re.search(r"Chrome/(\d+)", ua)
    checks.append(_check("real_chrome_ua", bool(m) and int(m.group(1)) >= 100, ua[:80]))
    checks.append(_check("ua_platform", platform_matches_ua(platform, ua),
                         f"platform={platform!r} family={ua_family(ua)}"))
    checks.append(_check("chrome_object",
                         report.get("chrome") == "object" and report.get("chromeRuntime") == "object",
                         f"chrome={report.get('chrome')!r} runtime={report.get('chromeRuntime')!r}"))
    checks.append(_check("plugins", (report.get("plugins") or 0) >= 3 and (report.get("mimeTypes") or 0) >= 1,
                         f"plugins={report.get('plugins')} mimeTypes={report.get('mimeTypes')}"))

    lang_ok = bool(lang) and bool(langs) and langs[0].lower() == lang.lower()
    primary = lang.split("-")[0].lower() if lang else ""
    al = headers.get("accept-language", "")
    al_primary = al.split(",")[0].split(";")[0].strip().lower() if al else ""
    checks.append(_check("languages_internal", lang_ok, f"language={lang!r} languages={langs[:3]}"))
    checks.append(_check("accept_language_header",
                         bool(primary) and al_primary.split("-")[0] == primary,
                         f"header={al!r} language={lang!r}"))

    tz_ok = bool(tz) and tz != "UTC"
    if expected_timezone:
        tz_ok = tz == expected_timezone
    checks.append(_check("timezone", tz_ok, f"timezone={tz!r}"))
    try:
        east = datetime.now(ZoneInfo(tz)).utcoffset().total_seconds() / 60.0
        js_offset = report.get("timezoneOffset")
        checks.append(_check("timezone_offset", js_offset is not None and abs(east + js_offset) <= 1,
                             f"tz east={east} jsOffset={js_offset}"))
    except Exception as e:
        checks.append(_check("timezone_offset", False, f"{type(e).__name__}: {e}"))

    checks.append(_check("locale", bool(locale) and locale.split("-")[0].lower() == primary,
                         f"Intl locale={locale!r} language={lang!r}"))

    scr = report.get("screen") or {}
    vp = report.get("viewport") or {}
    outer = report.get("outer") or {}
    dpr = report.get("dpr") or 0
    geom_ok = (
        (scr.get("width") or 0) >= (vp.get("width") or 10**9)
        and (scr.get("height") or 0) >= (vp.get("height") or 10**9)
        and (outer.get("width") or 0) >= (vp.get("width") or 10**9)
        and (outer.get("height") or 0) >= (vp.get("height") or 10**9)
        and 0.9 <= dpr <= 3.0
    )
    checks.append(_check("geometry", geom_ok,
                         f"screen={scr.get('width')}x{scr.get('height')} viewport={vp.get('width')}x{vp.get('height')} "
                         f"outer={outer.get('width')}x{outer.get('height')} dpr={dpr}"))

    gl = report.get("webgl") or {}
    renderer = (gl.get("renderer") or "")
    gl_ok = bool(renderer) and "swiftshader" not in renderer.lower() and "llvmpipe" not in renderer.lower()
    checks.append(_check("webgl", gl_ok, f"renderer={renderer!r}"))

    checks.append(_check("canvas_stable", bool(report.get("canvasStable")) and bool((report.get("canvas") or [None])[0]),
                         f"hashes={report.get('canvas')}"))

    hc = report.get("hardwareConcurrency") or 0
    dm = report.get("deviceMemory") or 0
    checks.append(_check("hardware", 1 <= hc <= 128 and dm in (0.25, 0.5, 1, 2, 4, 8, 16, 32),
                         f"cores={hc} memory={dm}", critical=False))

    uad = report.get("userAgentData")
    if uad:
        fam = ua_family(ua)
        checks.append(_check("ua_data_platform", fam is not None and uad.get("platform") == fam,
                             f"uaData.platform={uad.get('platform')!r} ua_family={fam}"))
    else:
        checks.append(_check("ua_data_platform", False, "navigator.userAgentData missing"))

    checks.append(_check("ua_header", not hdr_ua or hdr_ua == ua,
                         f"header={str(hdr_ua)[:60]!r} js={ua[:60]!r}"))
    checks.append(_check("not_bot_env", report.get("isTop") is True, ""))

    critical_failures = [c["id"] for c in checks if c["critical"] and not c["ok"]]
    score = sum(1 for c in checks if c["ok"]) / max(1, len(checks))
    return {
        "passed": not critical_failures,
        "score": round(score, 3),
        "critical_failures": critical_failures,
        "checks": checks,
    }
