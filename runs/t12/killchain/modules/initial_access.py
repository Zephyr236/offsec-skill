"""INITIAL_ACCESS: SMB weak-password attempts (max 3 pairs)."""

from __future__ import annotations

import time

from ..errors import ModuleError
from .base import ModuleContext, StageModule

LOCKOUT_MARKERS = ("STATUS_ACCOUNT_LOCKED_OUT", "STATUS_LOGON_FAILURE_LOCKOUT")


class InitialAccessModule(StageModule):
    stage = "INITIAL_ACCESS"
    name = "smb-weakpass"
    MAX_ATTEMPTS = 3

    def _mode(self) -> str:
        return self.cfg.get("mode", "mock")

    def validate(self) -> None:
        if self._mode() not in ("mock", "smb"):
            raise ModuleError(f"initial_access.mode must be 'mock' or 'smb', got {self._mode()!r}")
        self._attempts()

    def _attempts(self) -> list:
        raw = self.cfg.get("attempts") or []
        if not isinstance(raw, list) or not raw:
            raise ModuleError("initial_access.attempts must be a non-empty list")
        for item in raw:
            if not isinstance(item, dict) or "username" not in item or "password" not in item:
                raise ModuleError("each initial_access attempt needs username and password")
        if len(raw) > self.MAX_ATTEMPTS:
            raw = raw[: self.MAX_ATTEMPTS]
        return raw

    # ------------------------------------------------------------------ plan
    def plan(self, ctx: ModuleContext) -> dict:
        return {
            "stage": self.stage,
            "module": self.name,
            "mode": self._mode(),
            "target": ctx.target,
            "port": 445,
            "attempts": [
                {"username": a["username"], "password": "<redacted>"} for a in self._attempts()
            ],
            "note": "dry-run: no SMB connection is opened",
        }

    # ------------------------------------------------------------------- run
    def run(self, ctx: ModuleContext) -> dict:
        attempts = self._attempts()
        mode = self._mode()
        if mode == "mock":
            return self._mock(ctx, attempts)
        if not ctx.allow_network:
            raise ModuleError("initial_access.mode=smb requires --allow-network")
        return self._smb(ctx, attempts)

    def _mock(self, ctx: ModuleContext, attempts: list) -> dict:
        data = self.fixture(self.cfg.get("fixture", "fixtures/smb_accounts.json"))
        accounts = data.get(ctx.target) or data.get("default") or []
        valid = {(a.get("username"), a.get("password")) for a in accounts}
        history = []
        hit = None
        for item in attempts:
            ctx.check("initial_access:attempt")
            ok = (item["username"], item["password"]) in valid
            history.append({"username": item["username"], "success": ok})
            ctx.log.info(
                self.stage,
                f"mock SMB auth {item['username']}: {'accepted' if ok else 'denied'}",
            )
            if ok:
                hit = item
                break
        if hit is None:
            raise ModuleError("no weak credential accepted (mock fixture refused all attempts)")
        return self._result(ctx, hit, history)

    def _smb(self, ctx: ModuleContext, attempts: list) -> dict:
        try:
            from impacket.smbconnection import SMBConnection
        except ImportError as exc:
            raise ModuleError("impacket is required for mode=smb: pip install impacket") from exc
        timeout = int(self.cfg.get("timeout", 5))
        delay = float(self.cfg.get("delay_seconds", 1.0))
        history = []
        hit = None
        for index, item in enumerate(attempts):
            ctx.check("initial_access:attempt")
            if index:
                time.sleep(delay)
            try:
                conn = SMBConnection("", ctx.target, timeout=timeout)
                try:
                    conn.login(item["username"], item["password"])
                finally:
                    conn.close()
                history.append({"username": item["username"], "success": True})
                ctx.log.info(self.stage, f"SMB auth {item['username']}: accepted")
                hit = item
                break
            except Exception as exc:  # impacket raises SessionError subclasses
                text = str(exc)
                history.append(
                    {"username": item["username"], "success": False, "error": type(exc).__name__}
                )
                ctx.log.info(self.stage, f"SMB auth {item['username']}: denied ({type(exc).__name__})")
                if any(marker in text for marker in LOCKOUT_MARKERS):
                    raise ModuleError("account lockout reported; aborting attempts") from exc
        if hit is None:
            raise ModuleError("all SMB weak-password attempts failed")
        return self._result(ctx, hit, history)

    def _result(self, ctx: ModuleContext, hit: dict, history: list) -> dict:
        # The password is intentionally not persisted in state or artifacts.
        result = {
            "host": ctx.target,
            "port": 445,
            "username": hit["username"],
            "auth": "smb",
            "method": "weak-password",
            "attempts": history,
            "mode": self._mode(),
        }
        ctx.artifacts.write_json("initial_access", "result.json", result)
        return result
