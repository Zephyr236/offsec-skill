"""集中配置：所有可调常量、路径与环境变量覆盖。

设计原则：不把任何密码/密钥写进代码；域名与 client_id 全部可用环境变量覆盖，
便于 Tavily 更换 Auth0 配置后无需改代码。
"""
from __future__ import annotations

import os
from pathlib import Path

# ---- Tavily / Auth0 端点 -------------------------------------------------
APP_BASE = os.getenv("TAVILY_APP_BASE", "https://app.tavily.com")
API_BASE = os.getenv("TAVILY_API_BASE", "https://api.tavily.com")

# Auth0 自定义域名（被 Cloudflare WAF 硬拦，见 README）
CUSTOM_AUTH_HOST = os.getenv("TAVILY_CUSTOM_AUTH_HOST", "auth.tavily.com")

# Auth0 原生租户域名 —— 同一个 tenant、同一个 client，绕开自定义域名上的 WAF 规则。
TENANT_HOST = os.getenv("TAVILY_TENANT_HOST", "tavily.us.auth0.com")

# 从 app.tavily.com/api/auth/login 的 302 Location 里解析得到；保留默认值作为兜底。
CLIENT_ID = os.getenv("TAVILY_CLIENT_ID", "RRIAvvXNFxpfTWIozX1mXqLnyUmYSTrQ")
AUDIENCE = os.getenv("TAVILY_AUDIENCE", "tavily-platform-backend")
SCOPE = os.getenv("TAVILY_SCOPE", "openid profile email offline_access")
REDIRECT_URI = os.getenv("TAVILY_REDIRECT_URI", APP_BASE + "/api/auth/callback")

# ---- 本地状态 -------------------------------------------------------------
STATE_DIR = Path(os.getenv("TAVILY_CLI_HOME", str(Path.home() / ".tavily-cli")))
DEFAULT_STATE = Path(os.getenv("TAVILY_STATE", str(STATE_DIR / "session.json")))
DEFAULT_PROFILE = Path(os.getenv("TAVILY_PROFILE", str(STATE_DIR / "chrome-profile")))
ARTIFACT_DIR = Path(os.getenv("TAVILY_ARTIFACTS", str(Path(__file__).resolve().parent.parent / "artifacts")))

# ---- 浏览器指纹 -----------------------------------------------------------
# 尽量与 curl_cffi impersonate="chrome" 及本机 Chrome 大版本保持一致。
USER_AGENT = os.getenv(
    "TAVILY_UA",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
)
LOCALE = os.getenv("TAVILY_LOCALE", "en-US")
TIMEZONE = os.getenv("TAVILY_TZ", "Asia/Shanghai")
VIEWPORT = {"width": 1440, "height": 900}

# ---- 速率限制（护栏） -----------------------------------------------------
MIN_API_INTERVAL = float(os.getenv("TAVILY_MIN_API_INTERVAL", "1.0"))  # 秒/请求

# ---- Turnstile ------------------------------------------------------------
TURNSTILE_TOKEN_SELECTORS = (
    'input[name="captcha"]',
    'input[name="cf-turnstile-response"]',
    'textarea[name="cf-turnstile-response"]',
)
# Auth0 v2 验证码容器（实测站点密钥与容器）
DEFAULT_SITEKEY = os.getenv("TAVILY_TURNSTILE_SITEKEY", "0x4AAAAAACwSuI5jPtwnNwc5")


def percentile_paths() -> dict:
    return {
        "state": DEFAULT_STATE,
        "profile": DEFAULT_PROFILE,
        "artifacts": ARTIFACT_DIR,
    }
