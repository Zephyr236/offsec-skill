"""通用工具：日志、PKCE、cookie 解析、脱敏。"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import sys
from typing import Any, Iterable, Optional

_VERBOSE = False


def set_verbose(v: bool) -> None:
    global _VERBOSE
    _VERBOSE = v


def log(msg: str) -> None:
    print(f"[tavily] {msg}", file=sys.stderr, flush=True)


def vlog(msg: str) -> None:
    if _VERBOSE:
        log(msg)


# ---- PKCE ----------------------------------------------------------------
def pkce_pair(length: int = 48) -> tuple[str, str]:
    """返回 (code_verifier, code_challenge=S256(verifier))，满足 RFC 7636 43-128 字符要求。"""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(length)).rstrip(b"=").decode()
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


# ---- Set-Cookie 解析 ------------------------------------------------------
def raw_set_cookie(headers: Any, name: str) -> Optional[str]:
    """从响应头里取出某个 cookie 的“线上原值”（不做 URL 解码）。

    curl_cffi 的 headers 支持 get_list；requests 只合并成一条字符串。
    这里优先用 get_list，保证拿到的值与浏览器收到的一致。
    """
    values: Iterable[str]
    try:
        values = headers.get_list("set-cookie")  # type: ignore[attr-defined]
    except Exception:
        single = headers.get("set-cookie")
        values = [single] if single else []
    for raw in values:
        if not raw:
            continue
        first, _, _ = raw.partition(";")
        key, sep, val = first.partition("=")
        if sep and key.strip() == name:
            return val
    return None


# ---- URL / 回调 -----------------------------------------------------------
def rewrite_auth_host(url: str, tenant_host: str, custom_host: str) -> str:
    """把自定义 Auth0 域名换成租户域名，其余部分（路径/查询）保持不变。"""
    pattern = r"^https?://" + re.escape(custom_host) + r"(?=[:/]|$)"
    new_url, n = re.subn(pattern, "https://" + tenant_host, url, count=1)
    if n == 0:
        # 已经是租户域名或未知域名：原样返回
        return url
    return new_url


def parse_callback(url: str) -> dict:
    """解析 oauth 回调 URL 上的 code/state/error。"""
    from urllib.parse import parse_qs, urlsplit

    parts = urlsplit(url)
    q = parse_qs(parts.query)
    out = {k: v[0] for k, v in q.items() if v}
    out["_path"] = parts.path
    return out


# ---- 脱敏 ----------------------------------------------------------------
def mask(value: Optional[str], keep: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return value[:keep] + "…" + value[-keep:]


def jdump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)
