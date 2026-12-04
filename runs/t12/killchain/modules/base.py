"""Module contract shared by built-ins and plugins."""

from __future__ import annotations

import json
from pathlib import Path

from ..errors import ModuleError


class ModuleContext:
    """Everything a module needs, without exposing CLI internals."""

    def __init__(
        self,
        *,
        config: dict,
        state,
        base_dir,
        target: str,
        dry_run: bool,
        artifacts,
        log,
        guard,
        allow_network: bool,
    ):
        self.config = config
        self.state = state
        self.base_dir = Path(base_dir)
        self.target = target
        self.dry_run = dry_run
        self.artifacts = artifacts
        self.log = log
        self.guard = guard
        self.allow_network = allow_network

    def check(self, where: str = "") -> None:
        self.guard.check(where)

    def get(self, key, default=None):
        return self.state.get(key, default)

    def remember(self, key, value) -> None:
        self.state.set_context(key, value)

    @property
    def context(self) -> dict:
        return self.state.context()


class StageModule:
    stage = ""
    name = ""
    requires: tuple = ()

    def __init__(self, cfg: dict, base_dir):
        self.cfg = cfg or {}
        self.base_dir = Path(base_dir)

    # ------------------------------------------------------------------ hooks
    def validate(self) -> None:
        """Config sanity check, called once at registry build time."""

    def plan(self, ctx: ModuleContext) -> dict:
        """Describe the intended action without side effects (--dry-run)."""
        return {"stage": self.stage, "module": self.name, "action": "plan not implemented"}

    def run(self, ctx: ModuleContext) -> dict:
        raise ModuleError(f"{self.stage}: module {self.name!r} has no run() implementation")

    # --------------------------------------------------------------- helpers
    def require(self, ctx: ModuleContext) -> None:
        missing = [key for key in self.requires if not ctx.get(key)]
        if missing:
            raise ModuleError(
                f"{self.stage}: missing prerequisite context {missing}; "
                "complete the earlier stage first (or re-run without --fresh)"
            )

    def resolve(self, value) -> Path:
        p = Path(value).expanduser()
        return p if p.is_absolute() else self.base_dir / p

    def fixture(self, value):
        path = self.resolve(value)
        if not path.exists():
            raise ModuleError(f"fixture not found: {path}")
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ModuleError(f"invalid fixture JSON {path}: {exc}") from exc
