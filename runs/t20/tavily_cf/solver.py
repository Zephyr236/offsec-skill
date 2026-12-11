"""打码平台适配（Turnstile token 代取）。

适用场景：本机 IP 被 Turnstile 判定为高风险（一直 Verifying…），
但你又不想换出口 IP 时，用平台的住宅代理池代解，拿回 token 注入表单。

支持 CapSolver（AntiTurnstileTaskProxyLess）。API key 走环境变量
CAPSOLVER_API_KEY 或 --solver-key。
"""
from __future__ import annotations

import json
import os
import time
from typing import Optional

from .util import log, vlog


class SolverError(RuntimeError):
    pass


def _http_post(url: str, payload: dict, timeout: int = 30) -> dict:
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    try:
        from curl_cffi import requests as cr

        r = cr.post(url, data=body, headers=headers, impersonate="chrome", timeout=timeout)
    except ImportError:  # pragma: no cover
        import requests

        r = requests.post(url, data=body, headers=headers, timeout=timeout)
    try:
        return r.json()
    except Exception as exc:  # noqa: BLE001
        raise SolverError(f"打码平台返回非 JSON（HTTP {r.status_code}）：{r.text[:200]}") from exc


class CapSolver:
    def __init__(self, api_key: Optional[str] = None, base: str = "https://api.capsolver.com"):
        self.api_key = api_key or os.getenv("CAPSOLVER_API_KEY", "")
        if not self.api_key:
            raise SolverError("缺少 CapSolver API key（CAPSOLVER_API_KEY 或 --solver-key）。")
        self.base = base.rstrip("/")

    def solve_turnstile(
        self,
        sitekey: str,
        page_url: str,
        *,
        action: Optional[str] = None,
        cdata: Optional[str] = None,
        timeout: int = 150,
    ) -> str:
        task: dict = {
            "type": "AntiTurnstileTaskProxyLess",
            "websiteURL": page_url,
            "websiteKey": sitekey,
        }
        if action or cdata:
            task["metadata"] = {k: v for k, v in (("action", action), ("cdata", cdata)) if v}
        created = _http_post(f"{self.base}/createTask", {"clientKey": self.api_key, "task": task})
        if created.get("errorId"):
            raise SolverError(f"createTask 失败：{created.get('errorCode')} {created.get('errorDescription')}")
        task_id = created.get("taskId")
        if not task_id:
            raise SolverError(f"createTask 未返回 taskId：{created}")
        vlog(f"capsolver task={task_id}")

        deadline = time.time() + timeout
        delay = 2.0
        while time.time() < deadline:
            time.sleep(delay)
            delay = min(delay + 1.0, 5.0)
            res = _http_post(f"{self.base}/getTaskResult", {"clientKey": self.api_key, "taskId": task_id})
            if res.get("errorId"):
                raise SolverError(f"getTaskResult 失败：{res.get('errorCode')} {res.get('errorDescription')}")
            status = res.get("status")
            if status == "ready":
                token = (res.get("solution") or {}).get("token")
                if not token:
                    raise SolverError(f"平台返回 ready 但没有 token：{res}")
                log("打码平台已返回 Turnstile token")
                return token
            vlog(f"capsolver status={status}")
        raise SolverError(f"打码平台 {timeout}s 内未解决 Turnstile。")


def make_solver(name: Optional[str], api_key: Optional[str] = None):
    if not name or name == "none":
        return None
    if name.lower() == "capsolver":
        return CapSolver(api_key)
    raise SolverError(f"未知打码平台：{name}（目前支持 capsolver）")
