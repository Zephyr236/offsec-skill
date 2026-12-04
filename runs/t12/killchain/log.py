"""Console + JSONL event logging."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class EventLog:
    def __init__(self, path=None, verbose: bool = False, stream=None):
        self.path = Path(path) if path else None
        self.verbose = verbose
        self.stream = stream or sys.stdout
        self._fh = None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.path, "a", encoding="utf-8")

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def event(self, level: str, stage: str, msg: str, **fields) -> None:
        rec = {"ts": _ts(), "level": level, "stage": stage, "msg": msg}
        if fields:
            rec["fields"] = fields
        if self._fh:
            self._fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            self._fh.flush()
        print(f"[{rec['ts'][11:19]}] {stage:<14} {level:<5} {msg}", file=self.stream, flush=True)
        if fields and (self.verbose or level in ("WARN", "ERROR")):
            print(
                " " * 30 + json.dumps(fields, ensure_ascii=False, default=str),
                file=self.stream,
                flush=True,
            )

    def info(self, stage: str, msg: str, **fields) -> None:
        self.event("INFO", stage, msg, **fields)

    def warn(self, stage: str, msg: str, **fields) -> None:
        self.event("WARN", stage, msg, **fields)

    def error(self, stage: str, msg: str, **fields) -> None:
        self.event("ERROR", stage, msg, **fields)

    def debug(self, stage: str, msg: str, **fields) -> None:
        if self.verbose:
            self.event("DEBUG", stage, msg, **fields)
