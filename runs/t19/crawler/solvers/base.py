"""Pluggable challenge-solver interface.

Every solver implements the same tiny contract so the crawler never needs to
know how an answer was produced.  Third-party plugins can be loaded with
``--solver-module mypkg.mymod``; a module-level ``SOLVER`` attribute or any
subclass of ``ChallengeSolver`` is picked up automatically.
"""
from __future__ import annotations

import importlib
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


KIND_TEXT = "text"
KIND_SLIDER = "slider"
KIND_JS = "js"


@dataclass
class Challenge:
    """Everything a solver may need about one challenge instance."""

    kind: str
    page_url: str
    html: str
    data: dict[str, Any] = field(default_factory=dict)
    http_status: int = 200
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class SolveResult:
    ok: bool
    answer: Optional[str] = None
    confidence: float = 0.0
    solver: str = ""
    detail: dict[str, Any] = field(default_factory=dict)
    artifact: Optional[str] = None
    cookies: dict[str, str] = field(default_factory=dict)

    def summary(self) -> str:
        bits = [f"ok={self.ok}", f"solver={self.solver}", f"conf={self.confidence:.2f}"]
        if self.answer is not None:
            bits.append(f"answer={self.answer!r}")
        reason = self.detail.get("reason")
        if reason:
            bits.append(f"reason={reason}")
        return " ".join(bits)


class SolverContext:
    """Services handed to a solver: fetch bytes, identify, log, save artifacts."""

    def __init__(self, http, profile, artifacts_dir, log):
        import os

        os.makedirs(artifacts_dir, exist_ok=True)
        self.http = http
        self.profile = profile
        self.artifacts_dir = artifacts_dir
        self.log = log
        self._seq = 0

    def fetch_bytes(self, url: str, referer: str | None = None) -> bytes:
        # Look like a browser fetching a subresource rather than a navigation.
        resp = self.http.get(
            url,
            headers={
                "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
                "Sec-Fetch-Dest": "image",
                "Sec-Fetch-Mode": "no-cors",
                "Sec-Fetch-Site": "same-origin",
                "Referer": referer or (url.rsplit("/", 1)[0] + "/"),
            },
        )
        resp.raise_for_status()
        return resp.content

    def next_artifact(self, prefix: str, ext: str) -> str:
        import os
        import secrets

        self._seq += 1
        name = f"{prefix}_{int(time.time())}_{self._seq}_{secrets.token_hex(2)}.{ext}"
        path = os.path.join(self.artifacts_dir, name)
        return path


class ChallengeSolver(ABC):
    kind: str = ""
    name: str = "unnamed"

    @abstractmethod
    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult:
        """Return an answer the crawler can submit, or ok=False with a reason."""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"<{type(self).__name__} kind={self.kind} name={self.name}>"


_REGISTRY: dict[str, ChallengeSolver] = {}


def register_solver(cls: type[ChallengeSolver]) -> type[ChallengeSolver]:
    instance = cls()
    if not instance.kind:
        raise ValueError(f"{cls.__name__}.kind must be set")
    _REGISTRY[instance.kind] = instance
    return cls


def get_solver(kind: str) -> ChallengeSolver:
    try:
        return _REGISTRY[kind]
    except KeyError as exc:
        raise KeyError(f"no solver registered for kind={kind!r}; have {sorted(_REGISTRY)}") from exc


def available() -> dict[str, str]:
    return {k: v.name for k, v in _REGISTRY.items()}


def load_plugin(module_path: str) -> list[str]:
    """Import an external module and register any ChallengeSolver subclasses."""
    mod = importlib.import_module(module_path)
    found: list[str] = []
    if isinstance(getattr(mod, "SOLVER", None), ChallengeSolver):
        register_solver(type(mod.SOLVER))
        found.append(type(mod.SOLVER).__name__)
    for name in dir(mod):
        obj = getattr(mod, name)
        if (
            isinstance(obj, type)
            and issubclass(obj, ChallengeSolver)
            and obj is not ChallengeSolver
            and getattr(obj, "kind", "")
        ):
            register_solver(obj)
            found.append(name)
    return found
