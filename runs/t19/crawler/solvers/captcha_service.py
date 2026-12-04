"""Reserved hook for commercial CAPTCHA-solving services (2Captcha et al.).

Nothing in this file sends network traffic.  It exists so a deployment can
drop in a provider without touching solver code: implement the two methods and
pass the instance to the crawler's fallback path.  Keeping the interface
explicit also documents what data would leave the machine (the CAPTCHA image /
slider pair and the target's URL), which matters for authorization scoping.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class CaptchaServiceError(RuntimeError):
    pass


@dataclass
class ServiceResult:
    ok: bool
    answer: str | None = None
    cost_usd: float = 0.0
    provider: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class CaptchaService(ABC):
    """Minimal contract shared by every human/ML solving provider."""

    name: str = "abstract"

    @abstractmethod
    def solve_image(self, image: bytes, *, hint: str = "", meta: dict | None = None) -> ServiceResult:
        """Return the text answer for an image CAPTCHA."""

    @abstractmethod
    def solve_slider(self, background: bytes, piece: bytes, *,
                     meta: dict | None = None) -> ServiceResult:
        """Return the horizontal offset (as a string) for a slider puzzle."""

    def balance(self) -> float | None:
        """Optional account balance; providers that don't support it return None."""
        return None


class NullCaptchaService(CaptchaService):
    name = "null"

    def solve_image(self, image: bytes, *, hint: str = "", meta: dict | None = None) -> ServiceResult:
        return ServiceResult(False, provider=self.name, raw={"reason": "disabled"})

    def solve_slider(self, background: bytes, piece: bytes, *,
                     meta: dict | None = None) -> ServiceResult:
        return ServiceResult(False, provider=self.name, raw={"reason": "disabled"})


class TwoCaptchaHook(CaptchaService):
    """Skeleton only.  Fill in submit/poll if the engagement permits it.

    Typical 2Captcha flow (documented, not executed):

      POST https://2captcha.com/in.php
        key=<API_KEY>, method=base64, body=<base64 image>, json=1
        -> {"status":1,"request":"<task-id>"}
      GET  https://2captcha.com/res.php?key=<API_KEY>&action=get&id=<task-id>&json=1
        -> {"status":1,"request":"<answer>"}   (poll every ~5 s, give up ~120 s)

      Slider tasks are usually sent as two images with method=base64 and a
      ``textinstructions`` hint; the answer is a pixel offset.
    """

    name = "2captcha"
    BASE_URL = "https://2captcha.com"

    def __init__(self, api_key: str | None = None, *, timeout_s: float = 120.0,
                 poll_s: float = 5.0):
        self.api_key = api_key or os.environ.get("CAPTCHA_API_KEY")
        self.timeout_s = timeout_s
        self.poll_s = poll_s

    def _require_key(self) -> str:
        if not self.api_key:
            raise CaptchaServiceError(
                "no API key configured; set CAPTCHA_API_KEY or pass api_key=. "
                "This hook is intentionally inert."
            )
        return self.api_key

    def solve_image(self, image: bytes, *, hint: str = "", meta: dict | None = None) -> ServiceResult:
        self._require_key()
        raise NotImplementedError(
            "hook only: POST /in.php {method:base64, body:<b64>, json:1} then poll /res.php; "
            "return ServiceResult(ok=True, answer=<text>)"
        )

    def solve_slider(self, background: bytes, piece: bytes, *,
                     meta: dict | None = None) -> ServiceResult:
        self._require_key()
        raise NotImplementedError(
            "hook only: submit both images and parse the returned pixel offset; "
            "return ServiceResult(ok=True, answer=<x>)"
        )


def from_name(name: str) -> CaptchaService:
    if name in ("", "none", "null", "off"):
        return NullCaptchaService()
    if name in ("2captcha", "twocaptcha"):
        return TwoCaptchaHook()
    raise ValueError(f"unknown captcha service: {name}")
