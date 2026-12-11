"""CAPTCHA-solving platform hook (2captcha-compatible HTTP shape).

The interface is fully defined and wired into the solver chain, but no key is
configured by default and the client is never called unless explicitly enabled
with ``--platform 2captcha --platform-key ...``.
"""
from __future__ import annotations

import base64
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import requests


@dataclass
class PlatformResult:
    ok: bool
    token: Optional[str] = None
    text: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    cost: Optional[float] = None
    error: Optional[str] = None


class CaptchaPlatform(ABC):
    name = "abstract"

    @abstractmethod
    def solve_image(self, image: bytes, kind: str = "auto", meta: Optional[Dict[str, Any]] = None) -> PlatformResult:
        """Return plain text (arithmetic answer / typed text) for an image."""

    @abstractmethod
    def solve_turnstile(self, page_url: str, sitekey: str,
                        action: Optional[str] = None, cdata: Optional[str] = None) -> PlatformResult:
        """Return a Turnstile token to inject into the page."""

    @abstractmethod
    def solve_recaptcha_v2(self, page_url: str, sitekey: str,
                           invisible: bool = False) -> PlatformResult:
        """Return a g-recaptcha-response token."""

    def balance(self) -> Optional[float]:
        return None

    @property
    def enabled(self) -> bool:
        return False


class NoopPlatform(CaptchaPlatform):
    name = "none"

    def solve_image(self, image: bytes, kind: str = "auto", meta=None) -> PlatformResult:
        return PlatformResult(ok=False, error="platform disabled")

    def solve_turnstile(self, page_url: str, sitekey: str, action=None, cdata=None) -> PlatformResult:
        return PlatformResult(ok=False, error="platform disabled")

    def solve_recaptcha_v2(self, page_url: str, sitekey: str, invisible: bool = False) -> PlatformResult:
        return PlatformResult(ok=False, error="platform disabled")


class TwoCaptchaPlatform(CaptchaPlatform):
    """2captcha-compatible client.

    Endpoint contract (also implemented by capmonster/anti-captcha gateways
    that speak the same dialect):

      POST {base}/in.php    key, method, ...     -> "OK|<task_id>"
      GET  {base}/res.php   key, action=get&id=  -> "OK|<token>" | "CAPCHA_NOT_READY"
    """

    name = "2captcha"
    DEFAULT_BASE = "https://2captcha.com"

    def __init__(
        self,
        api_key: str,
        base_url: Optional[str] = None,
        timeout: float = 180.0,
        poll_interval: float = 5.0,
        session: Optional[requests.Session] = None,
        enabled: bool = True,
    ):
        self.api_key = api_key
        self.base_url = (base_url or os.environ.get("CAPTCHA_PLATFORM_URL") or self.DEFAULT_BASE).rstrip("/")
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.session = session or requests.Session()
        self._enabled = bool(api_key) and enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    # ---- low level -------------------------------------------------------
    def _submit(self, payload: Dict[str, Any]) -> str:
        if not self._enabled:
            raise RuntimeError("platform disabled (no api key)")
        data = {"key": self.api_key, "json": 0}
        data.update(payload)
        r = self.session.post(f"{self.base_url}/in.php", data=data, timeout=30)
        r.raise_for_status()
        body = r.text.strip()
        if body.startswith("OK|"):
            return body.split("|", 1)[1]
        raise RuntimeError(f"submit rejected: {body[:200]}")

    def _poll(self, task_id: str) -> str:
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            r = self.session.get(
                f"{self.base_url}/res.php",
                params={"key": self.api_key, "action": "get", "id": task_id},
                timeout=30,
            )
            r.raise_for_status()
            body = r.text.strip()
            if body == "CAPCHA_NOT_READY":
                time.sleep(self.poll_interval)
                continue
            if body.startswith("OK|"):
                return body.split("|", 1)[1]
            raise RuntimeError(f"poll failed: {body[:200]}")
        raise TimeoutError(f"captcha task {task_id} not ready within {self.timeout}s")

    def _solve(self, payload: Dict[str, Any], result_field: str = "token") -> PlatformResult:
        if not self._enabled:
            return PlatformResult(ok=False, error="platform disabled (no api key)")
        try:
            tid = self._submit(payload)
            value = self._poll(tid)
            kwargs = {result_field: value}
            if result_field == "token":
                return PlatformResult(ok=True, token=value, raw={"task_id": tid})
            return PlatformResult(ok=True, text=value, raw={"task_id": tid})
        except Exception as e:
            return PlatformResult(ok=False, error=f"{type(e).__name__}: {e}")

    # ---- interface -------------------------------------------------------
    def solve_image(self, image: bytes, kind: str = "auto", meta=None) -> PlatformResult:
        payload = {
            "method": "base64",
            "body": base64.b64encode(image).decode("ascii"),
            "textinstructions": (meta or {}).get("instructions", "solve the captcha"),
        }
        return self._solve(payload, result_field="text")

    def solve_turnstile(self, page_url: str, sitekey: str,
                        action: Optional[str] = None, cdata: Optional[str] = None) -> PlatformResult:
        payload = {"method": "turnstile", "sitekey": sitekey, "pageurl": page_url}
        if action:
            payload["action"] = action
        if cdata:
            payload["data"] = cdata
        return self._solve(payload, result_field="token")

    def solve_recaptcha_v2(self, page_url: str, sitekey: str, invisible: bool = False) -> PlatformResult:
        payload = {
            "method": "userrecaptcha",
            "googlekey": sitekey,
            "pageurl": page_url,
        }
        if invisible:
            payload["invisible"] = 1
        return self._solve(payload, result_field="token")

    def balance(self) -> Optional[float]:
        if not self._enabled:
            return None
        try:
            r = self.session.get(
                f"{self.base_url}/res.php",
                params={"key": self.api_key, "action": "getbalance"},
                timeout=15,
            )
            body = r.text.strip()
            return float(body.split("|", 1)[1]) if body.startswith("OK|") else None
        except Exception:
            return None


class FakePlatform(CaptchaPlatform):
    """Test double.  Script results via ``script`` (list) or constant ``text``."""

    name = "fake"

    def __init__(self, text: Optional[str] = None, token: Optional[str] = None,
                 script: Optional[list] = None):
        self.text = text
        self.token = token
        self.script = list(script or [])
        self.calls: list = []

    @property
    def enabled(self) -> bool:
        return True

    def _next(self, kind: str):
        self.calls.append(kind)
        if self.script:
            return self.script.pop(0)
        if kind in ("turnstile", "recaptcha"):
            return PlatformResult(ok=bool(self.token), token=self.token)
        return PlatformResult(ok=bool(self.text), text=self.text)

    def solve_image(self, image: bytes, kind: str = "auto", meta=None) -> PlatformResult:
        return self._next("image")

    def solve_turnstile(self, page_url: str, sitekey: str, action=None, cdata=None) -> PlatformResult:
        return self._next("turnstile")

    def solve_recaptcha_v2(self, page_url: str, sitekey: str, invisible: bool = False) -> PlatformResult:
        return self._next("recaptcha")


def build_platform(name: str, api_key: Optional[str] = None, **kwargs) -> CaptchaPlatform:
    name = (name or "none").lower()
    if name in ("none", "off", ""):
        return NoopPlatform()
    if name in ("2captcha", "twocaptcha", "capmonster", "anticaptcha"):
        key = api_key or os.environ.get("CAPTCHA_API_KEY", "")
        return TwoCaptchaPlatform(key, **kwargs)
    if name == "fake":
        return FakePlatform(**kwargs)
    raise ValueError(f"unknown captcha platform {name!r}")
