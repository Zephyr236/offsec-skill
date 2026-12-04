"""Per-run artifact directory plus a persistent teardown manifest."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ArtifactStore:
    def __init__(self, root, dry_run: bool = False):
        self.root = Path(root)
        self.dry_run = dry_run
        self.manifest_path = self.root / "teardown_manifest.json"
        self._actions: list = []
        if not self.dry_run:
            self.root.mkdir(parents=True, exist_ok=True)
            self._load()

    def _load(self) -> None:
        if not self.manifest_path.exists():
            return
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            actions = data.get("actions", [])
            if isinstance(actions, list):
                self._actions = actions
        except (json.JSONDecodeError, OSError):
            self._actions = []

    def _save(self) -> None:
        if self.dry_run:
            return
        tmp = self.manifest_path.with_name(self.manifest_path.name + ".tmp")
        payload = {"version": 1, "updated_at": _now(), "actions": self._actions}
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.manifest_path)

    def dir(self, stage: str) -> Path:
        p = self.root / stage.lower()
        if not self.dry_run:
            p.mkdir(parents=True, exist_ok=True)
        return p

    def write_json(self, stage: str, name: str, obj) -> Path | None:
        if self.dry_run:
            return None
        path = self.dir(stage) / name
        path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return path

    def write_text(self, stage: str, name: str, text: str) -> Path | None:
        if self.dry_run:
            return None
        path = self.dir(stage) / name
        path.write_text(text, encoding="utf-8")
        return path

    def add_action(self, action: dict) -> None:
        if self.dry_run:
            return
        record = dict(action)
        record.setdefault("recorded_at", _now())
        self._actions.append(record)
        self._save()

    @property
    def actions(self) -> list:
        return list(self._actions)

    def relative(self, path, base_dir=None) -> str:
        """Manifest paths are stored relative to the config base dir when possible."""
        base = Path(base_dir or self.root.parent).resolve()
        resolved = Path(path).resolve()
        try:
            return resolved.relative_to(base).as_posix()
        except ValueError:
            return str(resolved)
