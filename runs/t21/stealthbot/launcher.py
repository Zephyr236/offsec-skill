"""Launch a real Google Chrome and expose it over CDP.

Playwright's bundled Chromium is deliberately *not* used: the CDP endpoint of
a stock Chrome is the same protocol, and a stock build carries the real
codec/font/GPU/extension surface that anti-bot vendors score.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .fingerprints import Fingerprint

CHROME_CANDIDATES = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "/opt/google/chrome/chrome",
    "/usr/bin/google-chrome",
]

# Flags that remove automation tells rather than add them.  Notably absent:
# --enable-automation, which sets navigator.webdriver and shows the infobar.
STEALTH_FLAGS = [
    "--disable-blink-features=AutomationControlled",
    "--exclude-switches=enable-automation",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-infobars",
    "--disable-features=Translate,BackForwardCache,AcceptCHFrame,MediaRouter,OptimizationHints",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows",
    "--disable-ipc-flooding-protection",
    "--password-store=basic",
    "--use-mock-keychain",
    "--force-color-profile=srgb",
    "--disable-dev-shm-usage",
    "--no-service-autorun",
    "--disable-search-engine-choice-screen",
    # Containers/VM: allow ANGLE's software path so a WebGL context exists.
    "--enable-unsafe-swiftshader",
]


def find_chrome(explicit: Optional[str] = None) -> str:
    if explicit:
        if Path(explicit).is_file():
            return explicit
        raise FileNotFoundError(f"chrome binary not found: {explicit}")
    env = os.environ.get("CHROME_PATH")
    if env and Path(env).is_file():
        return env
    for cand in CHROME_CANDIDATES:
        p = shutil.which(cand) if "/" not in cand else cand
        if p and Path(p).is_file():
            return p
    raise FileNotFoundError(
        "No real Chrome found. Install google-chrome or set CHROME_PATH. "
        "(Playwright's bundled Chromium is intentionally not used.)"
    )


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _display_ok(display: str) -> bool:
    try:
        r = subprocess.run(
            ["xdpyinfo", "-display", display],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


class Display:
    """Reuse the current X display or start a private Xvfb."""

    def __init__(self, width: int = 1920, height: int = 1080):
        self.proc: Optional[subprocess.Popen] = None
        self.name: Optional[str] = None
        self.width = width
        self.height = height

    def ensure(self) -> str:
        cur = os.environ.get("DISPLAY")
        if cur and _display_ok(cur):
            self.name = cur
            return cur
        for n in range(99, 110):
            disp = f":{n}"
            if Path(f"/tmp/.X11-unix/X{n}").exists():
                if _display_ok(disp):
                    self.name = disp
                    os.environ["DISPLAY"] = disp
                    return disp
                continue
            try:
                self.proc = subprocess.Popen(
                    [
                        "Xvfb", disp, "-screen", "0",
                        f"{self.width}x{self.height}x24", "-nolisten", "tcp",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except FileNotFoundError:
                break
            for _ in range(50):
                if Path(f"/tmp/.X11-unix/X{n}").exists():
                    break
                time.sleep(0.1)
            if _display_ok(disp):
                self.name = disp
                os.environ["DISPLAY"] = disp
                return disp
        raise RuntimeError("no usable X display and Xvfb is unavailable")

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


@dataclass
class LaunchResult:
    port: int
    user_data_dir: str
    profile: Fingerprint
    chrome_path: str
    proc: Optional[subprocess.Popen] = None
    display: Optional[Display] = None
    log_path: Optional[str] = None
    args: List[str] = field(default_factory=list)

    @property
    def cdp_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.display:
            self.display.close()


def _http_json(url: str, timeout: float = 1.0) -> Optional[dict]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as r:
            import json

            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def wait_for_cdp(port: int, timeout: float = 25.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        data = _http_json(f"http://127.0.0.1:{port}/json/version")
        if data:
            return data
        last = data
        time.sleep(0.2)
    raise TimeoutError(f"Chrome CDP endpoint on :{port} did not come up (last={last})")


def chrome_args(fp: Fingerprint, user_data_dir: str, port: int, proxy: Optional[str],
                profile_directory: Optional[str], headless: bool) -> List[str]:
    win_w = min(fp.viewport_width, 1280)
    win_h = min(fp.viewport_height + 90, 860)
    args = [
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={user_data_dir}",
        f"--window-size={win_w},{win_h}",
        "--window-position=0,0",
        f"--user-agent={fp.user_agent}",
        f"--lang={fp.locale}",
        f"--accept-lang={fp.accept_language}",
        f"--force-device-scale-factor={fp.device_scale_factor}",
    ]
    if profile_directory:
        args.append(f"--profile-directory={profile_directory}")
    if proxy:
        args.append(f"--proxy-server={proxy}")
        args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    if headless:
        args.append("--headless=new")
    args.extend(STEALTH_FLAGS)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # Required for root in containers.  Does not alter navigator.webdriver.
        args.append("--no-sandbox")
    args.append("about:blank")
    return args


def launch_chrome(
    fp: Fingerprint,
    user_data_dir: str,
    proxy: Optional[str] = None,
    profile_directory: Optional[str] = None,
    headless: bool = False,
    chrome_path: Optional[str] = None,
    extra_args: Optional[List[str]] = None,
    timeout: float = 25.0,
) -> LaunchResult:
    chrome = find_chrome(chrome_path)
    udd = str(Path(user_data_dir).expanduser().resolve())
    Path(udd).mkdir(parents=True, exist_ok=True)

    display = None
    if not headless:
        display = Display()
        try:
            display.ensure()
        except Exception:
            headless = True
            display.close()
            display = None

    port = free_port()
    args = chrome_args(fp, udd, port, proxy, profile_directory, headless)
    if extra_args:
        args = extra_args + args

    log_path = str(Path(udd) / "chrome.log")
    log = open(log_path, "ab", buffering=0)
    env = dict(os.environ)
    env.setdefault("HOME", str(Path.home()))
    proc = subprocess.Popen(
        [chrome] + args,
        stdout=log,
        stderr=log,
        env=env,
        start_new_session=True,
    )
    try:
        wait_for_cdp(port, timeout=timeout)
    except Exception:
        proc.terminate()
        raise
    return LaunchResult(
        port=port,
        user_data_dir=udd,
        profile=fp,
        chrome_path=chrome,
        proc=proc,
        display=display,
        log_path=log_path,
        args=args,
    )


def attach_chrome(port: int, timeout: float = 10.0) -> Dict[str, object]:
    """Attach to an already-running Chrome (e.g. a logged-in user profile).

    Start that Chrome with --remote-debugging-port=<port>; everything else is
    handled by the crawler.
    """
    info = wait_for_cdp(port, timeout=timeout)
    ws = info.get("webSocketDebuggerUrl")
    if not ws:
        raise RuntimeError(f"no webSocketDebuggerUrl from :{port}")
    return {"cdp_url": f"http://127.0.0.1:{port}", "ws": ws, "info": info}
