#!/usr/bin/env python3
"""环境自检（不联网）。退出码 0 表示关键依赖齐全。"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def line(name: str, ok: bool, detail: str = "") -> bool:
    print(f"[{'OK ' if ok else 'FAIL'}] {name:<18} {detail}")
    return ok


def main() -> int:
    ok = True
    print("== 运行环境 ==")
    print(f"python      {platform.python_version()} ({sys.executable})")
    print(f"platform    {platform.platform()}")
    print(f"DISPLAY     {os.environ.get('DISPLAY', '(unset)')}")
    print(f"xvfb socket {[str(p) for p in Path('/tmp/.X11-unix').glob('X*')]}")
    print()

    print("== Python 依赖 ==")
    try:
        import playwright

        ok &= line("playwright", True, getattr(playwright, "__version__", "?"))
    except Exception as e:  # noqa: BLE001
        ok &= line("playwright", False, str(e))
    try:
        import curl_cffi

        ok &= line("curl_cffi", True, curl_cffi.__version__)
    except Exception as e:  # noqa: BLE001
        line("curl_cffi", False, str(e) + "（退化为 requests）")

    print()
    print("== 浏览器 ==")
    sys.path.insert(0, str(ROOT))
    from tavily_cf.browser import find_chrome

    try:
        chrome = find_chrome()
        out = subprocess.run([chrome, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
        ok &= line("chrome", True, out or chrome)
    except Exception as e:  # noqa: BLE001
        ok &= line("chrome", False, str(e))

    xvfb = shutil.which("Xvfb")
    ok &= line("Xvfb", bool(xvfb or os.environ.get("DISPLAY")), xvfb or "no DISPLAY")

    print()
    print("== 目录 ==")
    from tavily_cf import config

    for label, p in (("state dir", config.STATE_DIR), ("profile", config.DEFAULT_PROFILE),
                     ("artifacts", config.ARTIFACT_DIR)):
        print(f"       {label:<10} {p}")
    print()
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
