"""Consistent browser fingerprints and rotation.

A fingerprint is not just a User-Agent string: the UA, Client Hints platform,
navigator.platform, locale, timezone, Accept-Language and viewport must all
tell the same story.  Rotating only the UA is the fastest way to get flagged.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Fingerprint:
    id: str
    ua: str
    platform: str            # navigator.platform
    ch_platform: str         # Sec-CH-UA-Platform / UA-CH platform
    locale: str              # e.g. en-US
    tz: str                  # IANA timezone
    languages: tuple[str, ...]
    viewport: tuple[int, int]
    screen: tuple[int, int]
    vendor: str
    hardware_concurrency: int
    stealth_browser: bool    # apply navigator.webdriver / plugin patches
    accept_language: str = ""
    color_scheme: str = "light"

    def __post_init__(self):
        if not self.accept_language:
            primary = self.locale.split("-")[0]
            vals = [self.locale, primary]
            object.__setattr__(
                self, "accept_language", ",".join(f"{v};q={q}" for v, q in zip(vals, ("0.9", "0.8")))
            )

    # ---- HTTP layer -----------------------------------------------------
    def http_headers(self) -> dict[str, str]:
        chrome_major = _chrome_major(self.ua)
        return {
            "User-Agent": self.ua,
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,"
                "image/avif,image/webp,image/apng,*/*;q=0.8"
            ),
            "Accept-Language": self.accept_language,
            "Accept-Encoding": "gzip, deflate",
            "sec-ch-ua": (
                f'"Chromium";v="{chrome_major}", "Google Chrome";v="{chrome_major}", '
                '"Not_A Brand";v="24"'
            ),
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": f'"{self.ch_platform}"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        }

    # ---- Browser layer --------------------------------------------------
    def browser_context_args(self) -> dict:
        args = {
            "user_agent": self.ua,
            "locale": self.locale,
            "timezone_id": self.tz,
            "viewport": {"width": self.viewport[0], "height": self.viewport[1]},
            "screen": {"width": self.screen[0], "height": self.screen[1]},
            "color_scheme": self.color_scheme,
            "device_scale_factor": 1,
            "is_mobile": False,
            "has_touch": False,
            "java_script_enabled": True,
        }
        return args

    def stealth_init_script(self) -> str:
        """Patch the noisy headless indicators.  Only used on stealth profiles."""
        langs = ", ".join(f'"{x}"' for x in self.languages)
        return f"""
        (() => {{
          const props = {{
            webdriver: undefined,
            platform: "{self.platform}",
            language: "{self.locale}",
            languages: [{langs}],
            hardwareConcurrency: {self.hardware_concurrency},
            vendor: "{self.vendor}",
          }};
          for (const [k, v] of Object.entries(props)) {{
            try {{ Object.defineProperty(Navigator.prototype, k, {{ get: () => v, configurable: true }}); }}
            catch (e) {{}}
          }}
          try {{
            Object.defineProperty(navigator, "plugins", {{
              get: () => {{
                const mk = (name, file) => ({{
                  name, filename: file, description: "", length: 1,
                  item: () => ({{ name, filename: file, description: "" }}),
                  namedItem: () => ({{ name, filename: file, description: "" }}),
                  [Symbol.iterator]: function* () {{ yield this.item(0); }},
                }});
                const arr = [
                  mk("PDF Viewer", "internal-pdf-viewer"),
                  mk("Chrome PDF Viewer", "internal-pdf-viewer"),
                  mk("Chromium PDF Viewer", "internal-pdf-viewer"),
                ];
                arr.item = (i) => arr[i] || null;
                arr.namedItem = (n) => arr.find((p) => p.name === n) || null;
                return arr;
              }},
              configurable: true,
            }});
          }} catch (e) {{}}
          try {{ window.chrome = window.chrome || {{ runtime: {{}} }}; }} catch (e) {{}}
          try {{
            const orig = navigator.permissions && navigator.permissions.query;
            if (orig) {{
              navigator.permissions.query = (p) =>
                p && p.name === "notifications"
                  ? Promise.resolve({{ state: Notification.permission, onchange: null }})
                  : orig.call(navigator.permissions, p);
            }}
          }} catch (e) {{}}
        }})();
        """


def _chrome_major(ua: str) -> str:
    for token in ua.split():
        if token.startswith("Chrome/"):
            return token.split("/", 1)[1].split(".", 1)[0]
    return "131"


WINDOWS_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)
MAC_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)
LINUX_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)


def default_profiles() -> list[Fingerprint]:
    """Five coherent identities.  The first one is a deliberately naive
    automation profile (no stealth patches) so the JS fingerprint check has
    something to catch; the crawler rotates away from it after the first
    block.  Identities 2-5 are hardened."""
    return [
        Fingerprint(
            id="fp-01-win-naive",
            ua=WINDOWS_UA.format(v=131),
            platform="Win32",
            ch_platform="Windows",
            locale="en-US",
            tz="America/New_York",
            languages=("en-US", "en"),
            viewport=(1366, 768),
            screen=(1920, 1080),
            vendor="Google Inc.",
            hardware_concurrency=8,
            stealth_browser=False,
        ),
        Fingerprint(
            id="fp-02-win-stealth",
            ua=WINDOWS_UA.format(v=130),
            platform="Win32",
            ch_platform="Windows",
            locale="en-US",
            tz="America/Chicago",
            languages=("en-US", "en"),
            viewport=(1536, 864),
            screen=(1920, 1080),
            vendor="Google Inc.",
            hardware_concurrency=12,
            stealth_browser=True,
        ),
        Fingerprint(
            id="fp-03-mac-stealth",
            ua=MAC_UA.format(v=130),
            platform="MacIntel",
            ch_platform="macOS",
            locale="en-GB",
            tz="Europe/London",
            languages=("en-GB", "en"),
            viewport=(1440, 900),
            screen=(2560, 1600),
            vendor="Google Inc.",
            hardware_concurrency=10,
            stealth_browser=True,
        ),
        Fingerprint(
            id="fp-04-linux-stealth",
            ua=LINUX_UA.format(v=132),
            platform="Linux x86_64",
            ch_platform="Linux",
            locale="de-DE",
            tz="Europe/Berlin",
            languages=("de-DE", "de", "en"),
            viewport=(1920, 1080),
            screen=(1920, 1080),
            vendor="Google Inc.",
            hardware_concurrency=16,
            stealth_browser=True,
        ),
        Fingerprint(
            id="fp-05-win-stealth-2",
            ua=WINDOWS_UA.format(v=132),
            platform="Win32",
            ch_platform="Windows",
            locale="fr-FR",
            tz="Europe/Paris",
            languages=("fr-FR", "fr", "en"),
            viewport=(1280, 720),
            screen=(1366, 768),
            vendor="Google Inc.",
            hardware_concurrency=6,
            stealth_browser=True,
        ),
    ]


class FingerprintPool:
    """Thread-safe cyclic pool with usage accounting."""

    def __init__(self, profiles: list[Fingerprint] | None = None):
        self._profiles = list(profiles or default_profiles())
        if not self._profiles:
            raise ValueError("at least one fingerprint required")
        self._idx = 0
        self._current = self._profiles[0]
        self._lock = threading.Lock()
        self.rotations = 0
        self.used: dict[str, int] = {p.id: 0 for p in self._profiles}
        self.used[self._current.id] += 1

    @property
    def current(self) -> Fingerprint:
        return self._current

    def rotate(self) -> Fingerprint:
        with self._lock:
            self._idx = (self._idx + 1) % len(self._profiles)
            self._current = self._profiles[self._idx]
            self.rotations += 1
            self.used[self._current.id] += 1
            return self._current

    def with_stealth(self) -> Fingerprint:
        """Promote the current identity to a stealth variant (browser layer)."""
        if self._current.stealth_browser:
            return self._current
        variants = [p for p in self._profiles if p.stealth_browser]
        if variants:
            # keep the same story (same UA family) where possible
            same = [p for p in variants if p.ua.split(")")[0] == self._current.ua.split(")")[0]]
            chosen = (same or variants)[0]
            self._current = chosen
            self._idx = self._profiles.index(chosen)
            self.rotations += 1
            self.used[chosen.id] += 1
            return chosen
        self._current = replace(self._current, stealth_browser=True)
        self.rotations += 1
        return self._current

    def snapshot(self) -> dict:
        return {
            "current": self._current.id,
            "rotations": self.rotations,
            "used": dict(self.used),
        }
