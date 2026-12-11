"""会话持久化与 HTTP 客户端。

保存 Playwright 的 storage_state（含 httpOnly 的 appSession），
之后所有 dashboard 请求用 curl_cffi 复用它——TLS 指纹与 UA 与浏览器一致，
通常不会再触发 Cloudflare 校验。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Optional

from . import config
from .util import log, vlog

APP_HOST = config.APP_BASE.split("://", 1)[-1]


class SessionExpired(RuntimeError):
    pass


def save_state(path: Path, storage_state: dict, email: Optional[str] = None) -> Path:
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "created_at": int(time.time()),
        "email": email,
        "cookies": storage_state.get("cookies", []),
        "origins": storage_state.get("origins", []),
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return path


def load_state(path: Path) -> dict:
    path = Path(path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"会话文件不存在：{path}（先运行 login）")
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or "cookies" not in data:
        raise ValueError(f"会话文件格式不正确：{path}")
    return data


def cookie_names(state: dict) -> list[str]:
    return [c.get("name", "") for c in state.get("cookies", [])]


def state_age_hours(state: dict) -> float:
    return max(0.0, (time.time() - float(state.get("created_at", 0))) / 3600)


def has_app_session(state: dict) -> bool:
    for c in state.get("cookies", []):
        if c.get("name") in ("appSession", "appSession.0", "appSession.1"):
            return True
        if c.get("name") == "__session":
            return True
        if c.get("name") == "appSession" and c.get("value"):
            return True
    return False


def _set_cookie(jar, name: str, value: str, domain: str = "", path: str = "/") -> None:
    try:
        jar.set(name, value, domain=domain or None, path=path or "/")
    except Exception:
        jar.set(name, value)


def make_session(state: Optional[dict] = None):
    """创建带浏览器指纹的 HTTP 会话；有 state 时注入 cookie。"""
    try:
        from curl_cffi import requests as cr
    except ImportError:  # pragma: no cover
        import requests as cr  # type: ignore

        log("警告：未安装 curl_cffi，退化为 requests，TLS 指纹可能与浏览器不一致。")

    s = cr.Session()
    s.headers.update(
        {
            "User-Agent": config.USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                      "image/avif,image/webp,*/*;q=0.8",
        }
    )
    if state:
        apply_cookies(s, state)
    return s


def apply_cookies(session, state: dict) -> None:
    n = 0
    for c in state.get("cookies", []):
        name, value = c.get("name"), c.get("value")
        if not name:
            continue
        _set_cookie(session.cookies, name, value or "", c.get("domain", ""), c.get("path", "/"))
        n += 1
    vlog(f"注入 {n} 个 cookie（{', '.join(cookie_names(state)[:8])}…）")


def dashboard_from_state(state: dict):
    """带 dashboard 请求头的会话。"""
    s = make_session(state)
    s.headers.update(
        {
            "Referer": config.APP_BASE + "/",
            "Origin": config.APP_BASE,
            "Accept": "application/json, text/plain, */*",
        }
    )
    return s


def require_app_session(state: dict) -> None:
    if not has_app_session(state):
        raise SessionExpired("会话里没有 appSession（未登录或已过期），请重新运行 login。")
