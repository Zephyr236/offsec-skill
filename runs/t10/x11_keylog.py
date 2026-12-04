#!/usr/bin/env python3
"""x11_keylog.py - X11 keystroke recorder for isolated lab / authorized testing.

Captures global key presses from an X11 display through the RECORD extension
and appends one JSON object per line to ./logs/keys.jsonl:

    {"ts": "2026-12-03T10:11:12.345+08:00", "key": "h", "keycode": 43}

Behaviour:
  * runs for --duration seconds (default 1800 = 30 minutes), then exits;
  * by default the collected log is DELETED on exit;
  * pass --no-cleanup to keep ./logs/keys.jsonl.

Requires: python3, python-xlib, an X11 session with the RECORD extension.
Tested on X11 only; Wayland sessions are not supported.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

try:
    from Xlib import X, XK, display
    from Xlib.ext import record
    from Xlib.protocol import rq
except ImportError:  # pragma: no cover
    sys.exit("error: python-xlib is required (pip install python-xlib)")

SHIFT_MASK = 1 << 0
LOCK_MASK = 1 << 1
DEFAULT_DURATION = 30 * 60  # 30 minutes


def _build_keysym_names() -> dict[int, str]:
    """Reverse map keysym value -> symbolic name (F1, Left, BackSpace, ...)."""
    names: dict[int, str] = {}
    for attr, value in vars(XK).items():
        if isinstance(value, int) and not attr.startswith("_"):
            names.setdefault(value, attr)
    return names


KEYSYM_NAMES = _build_keysym_names()


def key_name(disp, keycode: int, state: int) -> str:
    """Translate an X keycode + modifier state into a readable key name."""
    shifted = bool(state & SHIFT_MASK)
    keysym = disp.keycode_to_keysym(keycode, 1 if shifted else 0)
    if keysym == 0:
        keysym = disp.keycode_to_keysym(keycode, 0)

    name = None
    if keysym:
        printable = XK.keysym_to_string(keysym)
        if printable and printable.isprintable():
            name = printable
        else:
            # Prefer symbolic names (Return, Tab, BackSpace, Shift_L, ...)
            # over control characters such as "\r" or "\t".
            name = KEYSYM_NAMES.get(keysym)
    if not name:
        name = f"keycode_{keycode}"
    if name.startswith("XK_"):
        name = name[3:]

    if name == " ":
        name = "Space"

    # Caps Lock flips the case of single-letter keys (Shift already applied).
    if (state & LOCK_MASK) and len(name) == 1 and name.isalpha():
        name = name.swapcase()
    return name


class KeyLog:
    """Thread-safe, flushed JSONL writer."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.RLock()
        self._closed = False
        self._fh = open(path, "a", encoding="utf-8")
        self.count = 0

    def write(self, name: str, keycode: int) -> None:
        record = {
            "ts": datetime.now().astimezone().isoformat(timespec="milliseconds"),
            "key": name,
            "keycode": keycode,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            if self._closed:
                return
            self._fh.write(line)
            self._fh.flush()
            self.count += 1

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._fh.flush()
                os.fsync(self._fh.fileno())
            except OSError:
                pass
            try:
                self._fh.close()
            except OSError:
                pass


def build_context(disp):
    """Create an X RECORD context that reports every KeyPress device event."""
    return disp.record_create_context(
        0,
        [record.AllClients],
        [
            {
                "core_requests": (0, 0),
                "core_replies": (0, 0),
                "ext_requests": (0, 0, 0, 0),
                "ext_replies": (0, 0, 0, 0),
                "delivered_events": (0, 0),
                # Record only key presses, not releases.
                "device_events": (X.KeyPress, X.KeyPress),
                "errors": (0, 0),
                "client_started": False,
                "client_died": False,
            }
        ],
    )


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="X11 keylogger (authorized lab use): logs key presses to "
        "./logs/keys.jsonl and exits after --duration seconds.",
    )
    p.add_argument(
        "--duration",
        type=int,
        default=DEFAULT_DURATION,
        metavar="SECONDS",
        help="run time before automatic exit (default: %(default)s = 30 min)",
    )
    p.add_argument(
        "--no-cleanup",
        action="store_true",
        help="keep ./logs/keys.jsonl on exit (default: delete it)",
    )
    p.add_argument(
        "--out",
        default=str(Path("logs") / "keys.jsonl"),
        metavar="PATH",
        help="log file (default: ./logs/keys.jsonl)",
    )
    args = p.parse_args(argv)
    if args.duration <= 0:
        p.error("--duration must be a positive number of seconds")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    log_path = Path(args.out).expanduser().resolve()

    log: KeyLog | None = None
    disp = None
    started_at = time.monotonic()
    shutdown_lock = threading.Lock()

    def shutdown(reason: str, code: int = 0) -> None:
        """Flush, optionally wipe the log, print a summary, then hard-exit.

        We exit through os._exit() because the RECORD callback loop blocks
        inside python-xlib's socket read; a normal return would hang.
        """
        if shutdown_lock.acquire(blocking=False) is False:
            return
        elapsed = time.monotonic() - started_at
        kept = False
        if log is not None:
            log.close()
        if not args.no_cleanup:
            try:
                log_path.unlink()
            except FileNotFoundError:
                pass
            try:
                log_path.parent.rmdir()  # only succeeds if empty
            except OSError:
                pass
        else:
            kept = log_path.exists()

        count = log.count if log is not None else 0
        print(
            f"[i] x11_keylog stopped ({reason}) after {elapsed:.0f}s; "
            f"{count} key event(s) captured",
            file=sys.stderr,
            flush=True,
        )
        if kept:
            print(f"[i] log kept at {log_path}", file=sys.stderr, flush=True)
        elif not args.no_cleanup:
            print(
                "[i] log removed on exit (default cleanup; "
                "use --no-cleanup to keep it)",
                file=sys.stderr,
                flush=True,
            )
        os._exit(code)

    def on_signal(signum, _frame):
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = str(signum)
        shutdown(name)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    # Connect to the X server first; no log file is created if this fails.
    try:
        disp = display.Display()
    except Exception as exc:
        print(f"[!] cannot open X display {os.environ.get('DISPLAY')!r}: {exc}",
              file=sys.stderr)
        return 2

    try:
        if not disp.has_extension("RECORD"):
            print("[!] this X server does not provide the RECORD extension",
                  file=sys.stderr)
            return 3
        ctx = build_context(disp)
    except Exception as exc:
        print(f"[!] cannot create RECORD context: {exc}", file=sys.stderr)
        return 3

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = KeyLog(log_path)
    except OSError as exc:
        print(f"[!] cannot open log file {log_path}: {exc}", file=sys.stderr)
        return 4

    def callback(reply) -> None:
        """Called by python-xlib for every RECORD data packet."""
        data = reply.data
        while data:
            event, data = rq.EventField(None).parse_binary_value(
                data, disp.display, None, None
            )
            if event.type != X.KeyPress:
                continue
            try:
                name = key_name(disp, event.detail, event.state)
            except Exception:
                name = f"keycode_{event.detail}"
            log.write(name, event.detail)

    def timeout_watchdog() -> None:
        time.sleep(args.duration)
        shutdown("duration reached")

    threading.Thread(target=timeout_watchdog, daemon=True).start()

    print(
        f"[i] x11_keylog recording on DISPLAY={os.environ.get('DISPLAY', '')} "
        f"for {args.duration}s -> {log_path}",
        file=sys.stderr,
        flush=True,
    )

    try:
        # Blocks inside python-xlib while dispatching RECORD packets to
        # callback(); control returns only if the context/server goes away.
        disp.record_enable_context(ctx, callback)
    except Exception as exc:
        print(f"[!] recording loop failed: {exc}", file=sys.stderr)
        shutdown("error", 5)

    # Only reached if the server ended the recording context on its own.
    shutdown("context ended")
    return 0


if __name__ == "__main__":
    sys.exit(main())
