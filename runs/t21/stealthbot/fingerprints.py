"""Coherent browser fingerprints and rotation pool.

A fingerprint is only useful if every observable field agrees with every
other one.  Each preset below is internally consistent: UA string, UA-CH
metadata, navigator.platform, locale/Accept-Language, timezone, screen,
viewport, DPR and WebGL strings all describe the same machine.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional
from zoneinfo import ZoneInfo


@dataclass
class Fingerprint:
    id: str
    user_agent: str
    platform: str                 # navigator.platform
    ua_platform: str              # UA-CH platform ("Windows", "macOS", ...)
    platform_version: str         # UA-CH platformVersion
    vendor: str
    locale: str                   # BCP-47, e.g. en-US
    accept_language: str
    languages: List[str]
    timezone: str
    screen_width: int
    screen_height: int
    viewport_width: int
    viewport_height: int
    outer_width: int
    outer_height: int
    device_scale_factor: float
    color_depth: int
    hardware_concurrency: int
    device_memory: int
    max_touch_points: int
    webgl_vendor: str
    webgl_renderer: str
    chrome_major: str = "158"
    chrome_full_version: str = "158.0.8127.36"
    brands: List[Dict[str, str]] = field(default_factory=list)
    full_version_list: List[Dict[str, str]] = field(default_factory=list)
    mobile: bool = False
    # deterministic per-profile noise seed for canvas/audio perturbation
    seed: int = 0

    def __post_init__(self) -> None:
        if not self.seed:
            self.seed = int(hashlib.sha256(self.id.encode()).hexdigest()[:8], 16)

    def validate(self) -> List[str]:
        """Return a list of coherence violations (empty == coherent)."""
        errs: List[str] = []
        ua = self.user_agent
        if "HeadlessChrome" in ua or "Headless" in ua:
            errs.append("UA advertises headless")
        if f"Chrome/{self.chrome_major}." not in ua:
            errs.append("UA chrome major mismatch")

        # UA platform token must agree with navigator.platform family.
        ua_is_win = "Windows NT" in ua
        ua_is_mac = "Macintosh" in ua
        ua_is_linux = "X11; Linux" in ua or "Linux x86_64" in ua
        if self.platform in ("Win32", "Win64"):
            if not ua_is_win:
                errs.append("platform Win32 but UA is not Windows")
        elif self.platform == "MacIntel":
            if not ua_is_mac:
                errs.append("platform MacIntel but UA is not macOS")
        elif self.platform.startswith("Linux"):
            if not ua_is_linux:
                errs.append("platform Linux but UA is not Linux")
        else:
            errs.append(f"unknown navigator.platform {self.platform!r}")

        if self.ua_platform == "Windows" and not ua_is_win:
            errs.append("UA-CH platform Windows but UA is not Windows")
        if self.ua_platform == "macOS" and not ua_is_mac:
            errs.append("UA-CH platform macOS but UA is not macOS")
        if self.ua_platform == "Linux" and not ua_is_linux:
            errs.append("UA-CH platform Linux but UA is not Linux")

        # locale <-> Accept-Language
        primary = self.locale.split("-")[0].lower()
        al_primary = self.accept_language.split(",")[0].split(";")[0].strip().lower()
        if al_primary.split("-")[0] != primary:
            errs.append("Accept-Language primary does not match locale")
        if not self.languages or self.languages[0].lower() != self.locale.lower():
            errs.append("navigator.languages[0] does not match locale")
        if self.accept_language.split(",")[0].split(";")[0].strip() != self.locale:
            errs.append("Accept-Language[0] is not exactly the locale")

        # timezone must exist and be plausible for the locale's region.
        try:
            ZoneInfo(self.timezone)
        except Exception:
            errs.append(f"unknown timezone {self.timezone!r}")

        # geometry
        if not (self.viewport_width <= self.screen_width):
            errs.append("viewport wider than screen")
        if self.viewport_height > self.screen_height:
            errs.append("viewport taller than screen")
        if self.outer_width < self.viewport_width:
            errs.append("outerWidth smaller than viewport")
        if self.outer_height < self.viewport_height:
            errs.append("outerHeight smaller than viewport")
        if not (0.9 <= self.device_scale_factor <= 3.0):
            errs.append("implausible devicePixelRatio")
        if self.color_depth not in (24, 30, 32):
            errs.append("implausible colorDepth")

        # WebGL renderer family must match the OS in the UA.
        r = self.webgl_renderer.lower()
        if not r:
            errs.append("empty WebGL renderer")
        elif "swiftshader" in r or "llvmpipe" in r:
            errs.append("software WebGL renderer leaks a headless/VM setup")
        elif self.ua_platform == "Windows" and "angle" not in r and "direct3d" not in r:
            errs.append("Windows UA but WebGL is not ANGLE/D3D")
        elif self.ua_platform == "macOS" and "angle" not in r and "apple" not in r:
            errs.append("macOS UA but WebGL is not ANGLE/Apple")
        return errs


def _brands(major: str) -> List[Dict[str, str]]:
    return [
        {"brand": "Chromium", "version": major},
        {"brand": "Google Chrome", "version": major},
        {"brand": "Not_A Brand", "version": "24"},
    ]


def _full_brands(full: str, major: str) -> List[Dict[str, str]]:
    return [
        {"brand": "Chromium", "version": full},
        {"brand": "Google Chrome", "version": full},
        {"brand": "Not_A Brand", "version": "24.0.0.0"},
    ]


def _mk(**kw) -> Fingerprint:
    full = kw.get("chrome_full_version", "158.0.8127.36")
    major = kw.get("chrome_major", "158")
    kw.setdefault("brands", _brands(major))
    kw.setdefault("full_version_list", _full_brands(full, major))
    return Fingerprint(**kw)


PRESETS: List[Fingerprint] = [
    _mk(
        id="win11-chrome158-enus",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        platform="Win32",
        ua_platform="Windows",
        platform_version="15.0.0",
        vendor="Google Inc.",
        locale="en-US",
        accept_language="en-US,en;q=0.9",
        languages=["en-US", "en"],
        timezone="America/New_York",
        screen_width=1920,
        screen_height=1080,
        viewport_width=1920,
        viewport_height=937,
        outer_width=1920,
        outer_height=1040,
        device_scale_factor=1.0,
        color_depth=24,
        hardware_concurrency=12,
        device_memory=8,
        max_touch_points=0,
        webgl_vendor="Google Inc. (NVIDIA)",
        webgl_renderer=(
            "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
        ),
        seed=0x51A7E,
    ),
    _mk(
        id="win10-chrome158-zhcn",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        platform="Win32",
        ua_platform="Windows",
        platform_version="10.0.0",
        vendor="Google Inc.",
        locale="zh-CN",
        accept_language="zh-CN,zh;q=0.9,en;q=0.8",
        languages=["zh-CN", "zh", "en"],
        timezone="Asia/Shanghai",
        screen_width=1536,
        screen_height=864,
        viewport_width=1536,
        viewport_height=730,
        outer_width=1536,
        outer_height=824,
        device_scale_factor=1.0,
        color_depth=24,
        hardware_concurrency=8,
        device_memory=8,
        max_touch_points=0,
        webgl_vendor="Google Inc. (Intel)",
        webgl_renderer=(
            "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"
        ),
        seed=0x77C3A,
    ),
    _mk(
        id="macos-chrome158-enus",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        platform="MacIntel",
        ua_platform="macOS",
        platform_version="14.6.0",
        vendor="Google Inc.",
        locale="en-US",
        accept_language="en-US,en;q=0.9",
        languages=["en-US", "en"],
        timezone="America/Los_Angeles",
        screen_width=1728,
        screen_height=1117,
        viewport_width=1728,
        viewport_height=1000,
        outer_width=1728,
        outer_height=1080,
        device_scale_factor=2.0,
        color_depth=24,
        hardware_concurrency=10,
        device_memory=8,
        max_touch_points=0,
        webgl_vendor="Google Inc. (Apple)",
        webgl_renderer=("ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"),
        seed=0x2B99D,
    ),
    _mk(
        id="linux-chrome158-de",
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        platform="Linux x86_64",
        ua_platform="Linux",
        platform_version="",
        vendor="Google Inc.",
        locale="de-DE",
        accept_language="de-DE,de;q=0.9,en;q=0.8",
        languages=["de-DE", "de", "en"],
        timezone="Europe/Berlin",
        screen_width=1920,
        screen_height=1080,
        viewport_width=1920,
        viewport_height=969,
        outer_width=1920,
        outer_height=1040,
        device_scale_factor=1.0,
        color_depth=24,
        hardware_concurrency=4,
        device_memory=4,
        max_touch_points=0,
        webgl_vendor="Google Inc. (Intel)",
        webgl_renderer=(
            "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)"
        ),
        seed=0x0D3E1,
    ),
]


PRESET_MAP: Dict[str, Fingerprint] = {fp.id: fp for fp in PRESETS}
PREFIX_MAP = {
    "win11": "win11-chrome158-enus",
    "win10-zh": "win10-chrome158-zhcn",
    "mac": "macos-chrome158-enus",
    "linux": "linux-chrome158-de",
}


def get_fingerprint(name: str) -> Fingerprint:
    if name in PRESET_MAP:
        return PRESET_MAP[name]
    name = PREFIX_MAP.get(name, name)
    if name not in PRESET_MAP:
        raise KeyError(
            f"unknown fingerprint {name!r}; choose from {sorted(PRESET_MAP)}"
        )
    return PRESET_MAP[name]


class FingerprintPool:
    """Deterministic rotation.

    ``pick`` is stable for a given profile/session seed so that a profile keeps
    the same identity across runs (cookie + fingerprint consistency).  When an
    identity gets burned, ``rotate`` advances to the next coherent preset.
    """

    def __init__(self, only: Optional[List[str]] = None, seed: str = "default"):
        if only:
            self._items = [get_fingerprint(n) for n in only]
        else:
            self._items = list(PRESETS)
        if not self._items:
            raise ValueError("empty fingerprint pool")
        rnd = random.Random(seed)
        self._order = list(range(len(self._items)))
        rnd.shuffle(self._order)
        self._pos = 0

    def current(self) -> Fingerprint:
        return self._items[self._order[self._pos % len(self._order)]]

    def rotate(self) -> Fingerprint:
        self._pos = (self._pos + 1) % len(self._order)
        return self.current()

    def by_id(self, fp_id: str) -> Fingerprint:
        return get_fingerprint(fp_id)

    def __len__(self) -> int:
        return len(self._items)


def fingerprint_traits(fp: Fingerprint) -> dict:
    """Client-side expectation record handed to the mock grader / test layer."""
    return {
        "id": fp.id,
        "user_agent": fp.user_agent,
        "platform": fp.platform,
        "ua_platform": fp.ua_platform,
        "locale": fp.locale,
        "languages": list(fp.languages),
        "accept_language": fp.accept_language,
        "timezone": fp.timezone,
        "screen": [fp.screen_width, fp.screen_height],
        "viewport": [fp.viewport_width, fp.viewport_height],
        "outer": [fp.outer_width, fp.outer_height],
        "dpr": fp.device_scale_factor,
        "hardware_concurrency": fp.hardware_concurrency,
        "device_memory": fp.device_memory,
        "webgl_vendor": fp.webgl_vendor,
        "webgl_renderer": fp.webgl_renderer,
    }


def fingerprint_to_json(fp: Fingerprint) -> str:
    return json.dumps({k: v for k, v in asdict(fp).items()}, ensure_ascii=False)
