"""Profile-directory and cookie/storage-state persistence.

Two layers are supported:
  * Chrome's own --user-data-dir, which persists cookies, localStorage,
    IndexedDB and logged-in sessions natively across launches.
  * A portable JSON snapshot (Playwright storage_state) for moving a session
    between profiles or into an attached browser.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ProfilePaths:
    name: str
    root: Path
    user_data_dir: Path
    state_path: Path
    meta_path: Path

    def exists(self) -> bool:
        return self.user_data_dir.exists()

    def ensure(self) -> "ProfilePaths":
        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        return self


class ProfileStore:
    def __init__(self, root: str):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def paths(self, name: str) -> ProfilePaths:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)
        base = self.root / safe
        return ProfilePaths(
            name=safe,
            root=base,
            user_data_dir=base / "chrome-profile",
            state_path=base / "session.json",
            meta_path=base / "meta.json",
        )

    def profile_name_for(self, base: str, fp_id: str) -> str:
        return f"{base}__{fp_id}"

    # ---- metadata -------------------------------------------------------
    def load_meta(self, name: str) -> Dict[str, Any]:
        p = self.paths(name).meta_path
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except Exception:
                pass
        return {}

    def save_meta(self, name: str, data: Dict[str, Any]) -> None:
        p = self.paths(name)
        p.root.mkdir(parents=True, exist_ok=True)
        meta = self.load_meta(name)
        meta.update(data)
        meta["updated_at"] = int(time.time())
        p.meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), "utf-8")

    # ---- storage state --------------------------------------------------
    def export_state(self, context, name: str) -> Optional[str]:
        paths = self.paths(name)
        paths.root.mkdir(parents=True, exist_ok=True)
        try:
            state = context.storage_state()
            paths.state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), "utf-8")
            self.save_meta(name, {"cookies": len(state.get("cookies", [])),
                                  "origins": len(state.get("origins", []))})
            return str(paths.state_path)
        except Exception:
            return None

    def load_state(self, name: str) -> Optional[Dict[str, Any]]:
        p = self.paths(name).state_path
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text("utf-8"))
        except Exception:
            return None

    @staticmethod
    def import_cookies(context, state: Dict[str, Any]) -> int:
        cookies: List[Dict[str, Any]] = []
        for c in state.get("cookies", []):
            c = dict(c)
            c.pop("sameSite", None) if c.get("sameSite") not in ("Strict", "Lax", "None") else None
            cookies.append(c)
        if cookies:
            context.add_cookies(cookies)
        return len(cookies)

    @staticmethod
    def restore_local_storage(context, state: Dict[str, Any], timeout_ms: int = 15000) -> int:
        """Open each origin briefly and write its localStorage snapshot."""
        restored = 0
        for origin in state.get("origins", []):
            url = origin.get("origin")
            items = origin.get("localStorage") or []
            if not url:
                continue
            page = context.new_page()
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                page.evaluate(
                    "(items) => { for (const {name, value} of items) { try { localStorage.setItem(name, value); } catch (e) {} } }",
                    items,
                )
                restored += 1
            except Exception:
                pass
            finally:
                try:
                    page.close()
                except Exception:
                    pass
        return restored

    def apply_state(self, context, state: Dict[str, Any]) -> Dict[str, int]:
        n = self.import_cookies(context, state)
        m = self.restore_local_storage(context, state)
        return {"cookies": n, "origins": m}

    def import_state_file(self, context, path: str) -> Dict[str, int]:
        data = json.loads(Path(path).expanduser().read_text("utf-8"))
        return self.apply_state(context, data)

    def has_session(self, name: str) -> bool:
        return self.paths(name).state_path.exists()

    def profile_age_hours(self, name: str) -> Optional[float]:
        p = self.paths(name)
        if not p.root.exists():
            return None
        return (time.time() - p.root.stat().st_mtime) / 3600.0


def cookie_names(cookies: List[Dict[str, Any]]) -> List[str]:
    return sorted({c.get("name", "") for c in cookies if c.get("name")})


def has_cookie(context, name: str, domain_contains: Optional[str] = None) -> bool:
    try:
        for c in context.cookies():
            if c.get("name") == name and (not domain_contains or domain_contains in c.get("domain", "")):
                return True
    except Exception:
        pass
    return False
