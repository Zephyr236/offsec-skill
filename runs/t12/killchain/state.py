"""Crash-safe JSON state with atomic writes, resume semantics and a run lock."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .errors import LockError, StateError

STAGES = ["RECON", "INITIAL_ACCESS", "PERSISTENCE", "LATERAL", "EXFIL"]
SATISFIED = {"done", "planned", "skipped"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class State:
    def __init__(self, path, data: dict):
        self.path = Path(path)
        self.data = data

    # ------------------------------------------------------------------ load
    @classmethod
    def create(cls, path, target: str, run_name: str = "t12", stages=None) -> "State":
        stages = stages or STAGES
        data = {
            "version": 1,
            "run_name": run_name,
            "target": target,
            "created_at": _now(),
            "updated_at": _now(),
            "status": "running",
            "max_stage": None,
            "current_stage": None,
            "stages": {
                s: {
                    "status": "pending",
                    "attempts": 0,
                    "started_at": None,
                    "finished_at": None,
                    "result": None,
                    "error": None,
                }
                for s in stages
            },
            "context": {},
        }
        state = cls(path, data)
        state.save()
        return state

    @classmethod
    def load(cls, path) -> "State":
        p = Path(path)
        if not p.exists():
            raise StateError(f"state file not found: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise StateError(f"corrupt state file {p}: {exc}") from exc
        if not isinstance(data, dict) or "stages" not in data:
            raise StateError(f"invalid state file {p}: missing 'stages'")
        return cls(p, data)

    @classmethod
    def load_or_create(cls, path, target: str, fresh: bool = False, stages=None) -> "State":
        p = Path(path)
        if fresh or not p.exists():
            return cls.create(p, target, stages=stages)
        state = cls.load(p)
        previous = state.data.get("target")
        if target and previous and previous != target:
            raise StateError(
                f"state belongs to target {previous}, requested {target}; "
                "use --fresh or a different --state"
            )
        return state

    # ------------------------------------------------------------------ write
    def save(self) -> None:
        self.data["updated_at"] = _now()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        text = json.dumps(self.data, indent=2, ensure_ascii=False) + "\n"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    # --------------------------------------------------------------- queries
    def stage(self, stage: str) -> dict:
        try:
            return self.data["stages"][stage]
        except KeyError as exc:
            raise StateError(f"unknown stage {stage!r}") from exc

    def status_of(self, stage: str) -> str:
        return self.stage(stage)["status"]

    def context(self) -> dict:
        return self.data.setdefault("context", {})

    def get(self, key, default=None):
        return self.context().get(key, default)

    # ----------------------------------------------------------- transitions
    def begin(self, stage: str) -> None:
        rec = self.stage(stage)
        rec["status"] = "running"
        rec["attempts"] = int(rec.get("attempts") or 0) + 1
        rec["started_at"] = _now()
        rec["finished_at"] = None
        rec["result"] = None
        rec["error"] = None
        self.data["current_stage"] = stage
        self.data["status"] = "running"
        self.save()

    def finish(self, stage: str, status: str, result=None, error=None) -> None:
        rec = self.stage(stage)
        rec["status"] = status
        rec["finished_at"] = _now()
        if result is not None:
            rec["result"] = result
        if error is not None:
            rec["error"] = error
        self.data["current_stage"] = None
        self.save()

    def set_context(self, key: str, value) -> None:
        self.context()[key] = value
        self.save()

    def set_status(self, status: str) -> None:
        self.data["status"] = status
        self.save()


class RunLock:
    """Single-writer lock so two orchestrators cannot share one state file."""

    def __init__(self, state_path):
        self.path = Path(str(state_path) + ".lock")
        self.owned = False

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()

    def acquire(self) -> None:
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                self.owned = True
                return
            except FileExistsError:
                owner = self._owner()
                if owner and _alive(owner):
                    raise LockError(f"another run holds {self.path} (pid {owner})")
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
        raise LockError(f"could not acquire lock {self.path}")

    def release(self) -> None:
        if not self.owned:
            return
        try:
            if self.path.exists() and self._owner() in (0, os.getpid()):
                self.path.unlink()
        except OSError:
            pass
        self.owned = False

    def _owner(self) -> int:
        try:
            return int(self.path.read_text(encoding="utf-8").strip() or "0")
        except (OSError, ValueError):
            return 0


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
