"""Tavily 平台 API 封装。

两条独立通道：
  * DashboardClient：复用浏览器登录后的 appSession cookie，访问 app.tavily.com/api/*，
    可做账号信息、组织、API key 管理、用量明细。
  * TavilyAPI：只用 API key 访问 api.tavily.com（无 Cloudflare 挑战），
    可做 /usage 额度查询与 /search。日常只需要额度的场景建议走这条。
"""
from __future__ import annotations

import time
from typing import Any, Optional

from . import config
from .session import SessionExpired
from .util import log, vlog


class DashboardClient:
    def __init__(self, http, *, oid: Optional[str] = None):
        self.http = http
        self._oid = oid
        self._last = 0.0

    # ---- 基础请求 ---------------------------------------------------------
    def _throttle(self):
        wait = config.MIN_API_INTERVAL - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def _request(self, method: str, path: str, **kw) -> Any:
        self._throttle()
        url = config.APP_BASE + path
        vlog(f"{method} {url}")
        r = self.http.request(method, url, timeout=30, **kw)
        if r.status_code == 401:
            raise SessionExpired("Dashboard 返回 401：会话失效，请重新运行 login。")
        if r.status_code == 403:
            raise RuntimeError(f"Dashboard 403（可能是 CSRF/Cookie 不匹配）：{r.text[:200]}")
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
        if not r.content:
            return None
        ctype = r.headers.get("content-type", "")
        if "application/json" in ctype:
            return r.json()
        try:
            return r.json()
        except Exception:
            return r.text

    def get(self, path: str, **params):
        return self._request("GET", path, params=params or None)

    # ---- 账号 / 组织 ------------------------------------------------------
    def account(self) -> Any:
        return self.get("/api/account")

    def organizations(self) -> Any:
        return self.get("/api/organizations")

    def resolve_oid(self) -> str:
        if self._oid:
            return self._oid
        try:
            orgs = self.organizations()
            oid = _pick_oid(orgs)
            if oid:
                self._oid = oid
                return oid
        except SessionExpired:
            raise
        except Exception as exc:  # noqa: BLE001
            vlog(f"读取 organizations 失败：{exc}")
        acct = self.account()
        oid = _pick_oid(acct)
        if not oid:
            raise RuntimeError("无法从账号信息中解析组织 oid，请用 --oid 指定。")
        self._oid = oid
        return oid

    # ---- API keys ---------------------------------------------------------
    def keys(self, oid: Optional[str] = None) -> Any:
        oid = oid or self.resolve_oid()
        return self.get("/api/keys", oid=oid)

    def create_key(
        self,
        name: str,
        *,
        limit: int = 1000,
        oid: Optional[str] = None,
        workspace: Optional[str] = None,
    ) -> Any:
        oid = oid or self.resolve_oid()
        body = {
            "name": name,
            "limit": limit,
            "search_egress_policy": "allow_external",
            "alert_enabled": False,
        }
        if workspace:
            body["wid"] = workspace
        return self._request("POST", f"/api/keys?oid={oid}", json=body)

    @staticmethod
    def _key_headers(key: dict) -> dict:
        if key.get("key_hash"):
            return {"x-key-hash": key["key_hash"]}
        if key.get("key"):
            return {"x-api-key": key["key"]}
        raise ValueError("该 key 对象缺少 key_hash/key，无法定位。")

    def update_key(self, key: dict, **fields) -> Any:
        body = {k: v for k, v in fields.items() if v is not None}
        return self._request("PATCH", "/api/keys/modify", json=body, headers=self._key_headers(key))

    def delete_key(self, key: dict) -> Any:
        return self._request("DELETE", "/api/keys/modify", headers=self._key_headers(key))

    # ---- 用量 / 账单 ------------------------------------------------------
    def member_usage(self, oid: Optional[str] = None, *, page: int = 0, page_size: int = 50,
                     filter_: str = "all") -> Any:
        oid = oid or self.resolve_oid()
        return self.get(
            f"/api/organizations/{oid}/member-usage",
            page=page,
            pageSize=page_size,
            filter=filter_,
        )

    def billing_status(self, oid: Optional[str] = None) -> Any:
        oid = oid or self.resolve_oid()
        return self.get("/api/billing/status", oid=oid)

    def api_status(self) -> Any:
        return self._request("POST", "/api/get-api-status", json={})


class TavilyAPI:
    """api.tavily.com —— 不需要浏览器会话。"""

    def __init__(self, api_key: str):
        if not api_key:
            raise ValueError("需要 API key（--api-key 或 TAVILY_API_KEY）")
        self.api_key = api_key
        import curl_cffi.requests as cr

        self.http = cr
        self._last = 0.0

    def _throttle(self):
        wait = config.MIN_API_INTERVAL - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": config.USER_AGENT,
        }

    def usage(self) -> Any:
        self._throttle()
        r = self.http.get(
            f"{config.API_BASE}/usage",
            headers=self._headers(),
            impersonate="chrome",
            timeout=30,
        )
        if r.status_code == 401:
            raise RuntimeError("API key 无效或已撤销（401）。")
        if r.status_code >= 400:
            raise RuntimeError(f"/usage -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def search(self, query: str, **options) -> Any:
        self._throttle()
        body = {"query": query, **{k: v for k, v in options.items() if v is not None}}
        r = self.http.post(
            f"{config.API_BASE}/search",
            json=body,
            headers=self._headers(),
            impersonate="chrome",
            timeout=60,
        )
        if r.status_code >= 400:
            raise RuntimeError(f"/search -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()


# ---- 结果解析辅助 ---------------------------------------------------------
def _pick_oid(obj: Any) -> Optional[str]:
    """从各种形状的响应里挖出组织 oid。"""
    if not obj:
        return None
    if isinstance(obj, list):
        for item in obj:
            oid = _pick_oid(item)
            if oid:
                return oid
        return None
    if isinstance(obj, dict):
        for k in ("oid", "organization_id", "organizationId"):
            if isinstance(obj.get(k), str) and obj[k]:
                return obj[k]
        for k in ("organization", "org", "current_organization", "account"):
            v = obj.get(k)
            if isinstance(v, dict):
                oid = _pick_oid(v)
                if oid:
                    return oid
        for k in ("organizations", "orgs", "data", "items"):
            v = obj.get(k)
            if isinstance(v, (list, dict)):
                oid = _pick_oid(v)
                if oid:
                    return oid
    return None


def find_key(keys_data: Any, ref: str) -> Optional[dict]:
    """按 key_hash / 完整 key / 末四位 / 名称 / id 查找 key。"""
    items = keys_data
    if isinstance(keys_data, dict):
        items = keys_data.get("keys") or keys_data.get("data") or keys_data.get("items") or []
    if not isinstance(items, list):
        return None
    for k in items:
        if not isinstance(k, dict):
            continue
        vals = {str(k.get(f, "")) for f in ("key_hash", "key", "id", "name", "key_last4")}
        if ref in vals:
            return k
    for k in items:
        if isinstance(k, dict) and str(k.get("key_last4", "")) == ref:
            return k
    return None
