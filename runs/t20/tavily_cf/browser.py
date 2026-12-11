"""手动启动系统 Chrome，再用 Playwright 通过 CDP 接管。

为什么不用 playwright.chromium.launch()：
    实测（Chrome 158 + Playwright 1.62）Playwright 自带的 launch 会暴露自动化特征，
    Turnstile 永久停在 "Verifying…" 直到超时；而同样的机器、同样的 IP，
    手动起 Chrome（不带 --enable-automation）后 Turnstile 加载即自动 "Success!"。
    因此本模块只负责“干净地起浏览器”，自动化交互交给 CDP。
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Optional

from . import config
from .util import log, vlog

_CANDIDATES = (
    "google-chrome",
    "google-chrome-stable",
    "/usr/bin/google-chrome",
    "chromium",
    "chromium-browser",
)


def find_chrome() -> str:
    env = os.getenv("TAVILY_CHROME")
    if env and Path(env).exists():
        return env
    for name in _CANDIDATES:
        p = shutil.which(name) if not name.startswith("/") else (name if Path(name).exists() else None)
        if p:
            return p
    raise RuntimeError(
        "未找到 Chrome/Chromium。安装 google-chrome，或设置 TAVILY_CHROME=/path/to/chrome。"
    )


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _display_env() -> dict:
    env = dict(os.environ)
    if env.get("DISPLAY"):
        return env
    for n in (2, 1, 0):
        if Path(f"/tmp/.X11-unix/X{n}").exists():
            env["DISPLAY"] = f":{n}"
            return env
    raise RuntimeError(
        "没有可用的 X display。Turnstile 需要真实窗口：安装/启动 Xvfb 后重试，"
        "例如 `Xvfb :2 &` 并 export DISPLAY=:2，或 `xvfb-run -a python3 tavily_cli.py …`。"
    )


def _clean_stale_profile(profile: Path) -> None:
    profile.mkdir(parents=True, exist_ok=True)
    lock = profile / "SingletonLock"
    if lock.exists() or lock.is_symlink():
        # 只有确认没有进程占用时才清理；Chrome 用 symlink 编码 pid。
        try:
            target = os.readlink(lock)
            pid = int(target.split("-")[-1])
            os.kill(pid, 0)
            raise RuntimeError(f"profile {profile} 正被 pid={pid} 的 Chrome 使用。")
        except (OSError, ValueError):
            try:
                lock.unlink()
            except OSError:
                pass


class ChromeProcess:
    def __init__(self, proc: subprocess.Popen, port: int, profile: Path):
        self.proc = proc
        self.port = port
        self.profile = profile
        self.cdp_url = f"http://127.0.0.1:{port}"

    def alive(self) -> bool:
        return self.proc.poll() is None

    def close(self, timeout: float = 8.0) -> None:
        if not self.alive():
            return
        import signal

        try:
            # Chrome 会派生 renderer/gpu 子进程，按进程组一起收掉。
            os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            self.proc.wait(timeout=timeout)
        except Exception:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass


def launch(
    profile: Optional[Path] = None,
    *,
    port: Optional[int] = None,
    proxy: Optional[str] = None,
    headless: bool = False,
    extra_args: Optional[list[str]] = None,
) -> ChromeProcess:
    chrome = find_chrome()
    profile = Path(profile or config.DEFAULT_PROFILE).expanduser().resolve()
    _clean_stale_profile(profile)
    port = port or free_port()

    args = [
        chrome,
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={port}",
        # 干净的自动化痕迹：不要 --enable-automation（Playwright launch 会加）
        "--disable-blink-features=AutomationControlled",
        "--no-first-run",
        "--no-default-browser-check",
        "--password-store=basic",
        "--disable-dev-shm-usage",
        "--disable-features=Translate,MediaRouter",
        "--disable-background-networking",
        "--force-device-scale-factor=1",
        "--window-size=1440,900",
        "--window-position=0,0",
        f"--lang={config.LOCALE}",
        "about:blank",
    ]
    if os.geteuid() == 0:
        args.insert(1, "--no-sandbox")
    if headless:
        # 仅供调试：Turnstile 在 headless 下大概率不过，推荐 Xvfb + 有头模式。
        args.insert(1, "--headless=new")
    if proxy:
        args.insert(1, f"--proxy-server={proxy}")
    if extra_args:
        args.extend(extra_args)

    env = dict(os.environ) if headless else _display_env()
    vlog("chrome: " + " ".join(args))
    proc = subprocess.Popen(
        args,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    cp = ChromeProcess(proc, port, profile)
    wait_cdp(port, timeout=25, proc=proc)
    time.sleep(0.8)
    return cp


def wait_cdp(port: int, timeout: float = 25.0, proc: Optional[subprocess.Popen] = None) -> None:
    import urllib.request

    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"Chrome 启动后立即退出（code={proc.returncode}）。")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.3)
    raise RuntimeError(f"CDP 端口 {port} 在 {timeout}s 内未就绪：{last}")


def connect(playwright, cdp_url: str):
    """返回 CDP 连接的 Browser（调用方负责 close）。"""
    return playwright.chromium.connect_over_cdp(cdp_url)
