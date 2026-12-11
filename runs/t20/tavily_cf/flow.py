"""OAuth/OIDC 流程里与浏览器无关的一半：拿 authorize URL、改写域名、构造回调。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from . import config
from .util import log, raw_set_cookie, rewrite_auth_host, vlog


@dataclass
class AuthFlow:
    authorize_url: str            # 服务端下发的、指向 auth.tavily.com 的 URL
    tenant_url: str               # 改写为 tavily.us.auth0.com 后、浏览器真正访问的 URL
    verification_cookie: Optional[str]  # app.tavily.com 的 auth_verification 值
    state: str
    nonce: str


def _query(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items() if v}


def start_flow(http) -> AuthFlow:
    """请求 /api/auth/login，拿到 302 与 auth_verification cookie。

    http 需要是 curl_cffi/requests 的会话对象（允许 redirects=False）。
    """
    r = http.get(f"{config.APP_BASE}/api/auth/login", allow_redirects=False, timeout=25)
    loc = r.headers.get("location")
    if not loc:
        raise RuntimeError(
            f"/api/auth/login 未返回 Location（HTTP {r.status_code}）。"
            "可能被 Cloudflare 拦了，先运行 doctor 检查。"
        )
    cookie = raw_set_cookie(r.headers, "auth_verification")
    q = _query(loc)
    state = q.get("state", "")
    nonce = q.get("nonce", "")
    client_id = q.get("client_id") or config.CLIENT_ID
    vlog(f"authorize host={urlsplit(loc).netloc} client_id={client_id} state={state[:12]}…")
    tenant_url = rewrite_auth_host(loc, config.TENANT_HOST, config.CUSTOM_AUTH_HOST)
    return AuthFlow(
        authorize_url=loc,
        tenant_url=tenant_url,
        verification_cookie=cookie,
        state=state,
        nonce=nonce,
    )


def build_authorize_url(
    *,
    screen_hint: Optional[str] = None,
    login_hint: Optional[str] = None,
    tenant: bool = True,
) -> str:
    """在没有 app.tavily.com cookie 的场景（例如单独打开注册页）构造 authorize URL。

    注意：通过这种方式建立的登录没有 auth_verification cookie，回调到
    app.tavily.com 时会因 state 校验失败而报错。它只用于探测/手工调试。
    """
    from .util import pkce_pair

    _, challenge = pkce_pair()
    import secrets

    q = {
        "client_id": config.CLIENT_ID,
        "scope": config.SCOPE,
        "response_type": "code",
        "redirect_uri": config.REDIRECT_URI,
        "audience": config.AUDIENCE,
        "nonce": secrets.token_urlsafe(24),
        "state": secrets.token_urlsafe(24),
        "code_challenge_method": "S256",
        "code_challenge": challenge,
    }
    if screen_hint:
        q["screen_hint"] = screen_hint
    if login_hint:
        q["login_hint"] = login_hint
    host = config.TENANT_HOST if tenant else config.CUSTOM_AUTH_HOST
    return f"https://{host}/authorize?{urlencode(q)}"


def signup_url_from_login(login_url: str) -> Optional[str]:
    """从 /u/login/identifier?state=… 推出 /u/signup/identifier?state=…。"""
    parts = urlsplit(login_url)
    m = parts.path
    if "/u/login/identifier" not in m:
        return None
    path = m.replace("/u/login/identifier", "/u/signup/identifier")
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def callback_reached(url: str) -> bool:
    return url.startswith(config.APP_BASE) and "/api/auth/callback" in url


def describe_callback(url: str) -> str:
    q = parse_callback_q(url)
    if q.get("error"):
        return f"{q.get('error')}: {q.get('error_description', '')}"
    return "ok"


def parse_callback_q(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items() if v}
