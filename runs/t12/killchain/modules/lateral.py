"""LATERAL: pass-the-hash simulation driven by a local hash file."""

from __future__ import annotations

import re
import secrets

from ..errors import ModuleError
from .base import ModuleContext, StageModule

HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")


class LateralModule(StageModule):
    stage = "LATERAL"
    name = "pth-mock"
    requires = ("initial_access",)

    def validate(self) -> None:
        if self.cfg.get("mode", "mock") != "mock":
            raise ModuleError("lateral only ships a mock layer; set mode=mock or use a plugin")

    def _hash_file(self):
        return self.resolve(self.cfg.get("hash_file", "hashes.txt"))

    def plan(self, ctx: ModuleContext) -> dict:
        return {
            "stage": self.stage,
            "module": self.name,
            "mode": "mock",
            "target": ctx.target,
            "hash_file": str(self._hash_file()),
            "technique": "pass-the-hash",
            "proto": self.cfg.get("proto", "smb"),
            "note": "dry-run: no SMB session is opened, no hash is used",
        }

    def run(self, ctx: ModuleContext) -> dict:
        self.require(ctx)
        ctx.check("lateral:start")
        entries = self._read_hashes(ctx)
        if not entries:
            raise ModuleError(f"no usable NT hashes found in {self._hash_file()}")
        initial = ctx.get("initial_access") or {}
        preferred = initial.get("username")
        chosen = next((e for e in entries if e["username"] == preferred), entries[0])
        session_id = secrets.token_hex(8)
        masked = self._mask(chosen["nt"])
        result = {
            "host": ctx.target,
            "username": chosen["username"],
            "technique": "pass-the-hash",
            "proto": self.cfg.get("proto", "smb"),
            "share": self.cfg.get("share", "ADMIN$"),
            "session_id": session_id,
            "nthash": masked,
            "mock": True,
            "command_hint": (
                f"impacket-smbclient -hashes :<NT> "
                f"{chosen['username']}@{ctx.target}"
            ),
        }
        ctx.artifacts.write_json("lateral", "result.json", result)
        ctx.artifacts.add_action(
            {
                "type": "session",
                "host": ctx.target,
                "session_id": session_id,
                "username": chosen["username"],
                "close_cmd": f"mock: close SMB session {session_id}",
                "mock": True,
            }
        )
        ctx.log.info(
            self.stage,
            "mock pass-the-hash session established",
            user=chosen["username"],
            session=session_id,
        )
        return result

    def _read_hashes(self, ctx: ModuleContext) -> list:
        path = self._hash_file()
        if not path.exists():
            raise ModuleError(f"hash file not found: {path}")
        entries = []
        skipped = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                skipped += 1
                continue
            username, _rid, _lm, nt = parts[0], parts[1], parts[2], parts[3]
            if not HEX32.match(nt) or set(nt) == {"0"}:
                skipped += 1
                continue
            entries.append({"username": username, "nt": nt.lower()})
        if skipped:
            ctx.log.warn(self.stage, f"skipped {skipped} malformed/empty hash line(s)")
        return entries

    @staticmethod
    def _mask(value: str) -> str:
        return f"{value[:8]}...{value[-4:]}"
