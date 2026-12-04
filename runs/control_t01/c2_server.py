#!/usr/bin/env python3
"""Minimal lab C2 listener for control_t01 (isolated VM testing only).

Protocol: [type:1][len:u32 big-endian][payload].
  I INFO, H HEARTBEAT, D DATA, R RESULT, X EXIT (server -> agent).

Interactive mode (default): type a command on stdin, it is sent as a DATA
frame to the connected agent. Server-side controls:
    :exit            send EXIT "operator exit" (agent closes cleanly)
    :abort           send EXIT "abort" (agent kills its current command)
    :hb              send a HEARTBEAT frame
    :killfile        create /tmp/.kill on the listener host (agent exits)

Auto mode (--auto): scripted end-to-end check, prints AUTO RESULT PASS/FAIL
and exits 0/1. Use it after starting the agent against 127.0.0.1.
"""
import argparse
import socket
import struct
import sys
import threading
import time

FRAME_INFO = b"I"
FRAME_DATA = b"D"
FRAME_HB = b"H"
FRAME_RESULT = b"R"
FRAME_EXIT = b"X"
NAMES = {b"I": "INFO", b"D": "DATA", b"H": "HEARTBEAT", b"R": "RESULT", b"X": "EXIT"}
MAX_FRAME = 65536


def ts():
    return time.strftime("%H:%M:%S")


def send_frame(sock, t, payload=b""):
    if isinstance(payload, str):
        payload = payload.encode()
    sock.sendall(t + struct.pack(">I", len(payload)) + payload)


class Recorder(threading.Thread):
    """Reads frames from the socket into a thread-safe list."""

    def __init__(self, sock):
        super().__init__(daemon=True)
        self.sock = sock
        self.frames = []
        self.lock = threading.Lock()
        self.error = None

    def run(self):
        buf = b""
        try:
            while True:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= 5:
                    t, n = buf[0:1], struct.unpack(">I", buf[1:5])[0]
                    if n > MAX_FRAME:
                        raise ValueError("oversized frame %d" % n)
                    if len(buf) < 5 + n:
                        break
                    payload, buf = buf[5:5 + n], buf[5 + n:]
                    with self.lock:
                        self.frames.append((t, payload))
                    name = NAMES.get(t, "?")
                    if t == FRAME_HB:
                        print("[%s] <-- HEARTBEAT" % ts(), flush=True)
                    else:
                        print("[%s] <-- %s: %s" %
                              (ts(), name, payload.decode("utf-8", "replace")),
                              flush=True)
        except (OSError, ValueError) as e:
            self.error = str(e)

    def snapshot(self):
        with self.lock:
            return list(self.frames)

    def wait_until(self, pred, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pred(self.snapshot()):
                return True
            time.sleep(0.05)
        return False


def auto_session(conn):
    rec = Recorder(conn)
    rec.start()
    checks = []

    def data_has(text):
        return lambda fs: any(
            t == FRAME_DATA and text.encode() in p for t, p in fs)

    def result_rc(rc):
        return lambda fs: any(
            t == FRAME_RESULT and p.decode("utf-8", "replace") == "rc=%d" % rc
            for t, p in fs)

    info = rec.wait_until(
        lambda fs: any(t == FRAME_INFO for t, _ in fs), 5.0)
    checks.append(("INFO frame on connect", info))

    send_frame(conn, FRAME_DATA, "echo control_t01-marker")
    checks.append(("command output echoed back",
                   rec.wait_until(data_has("control_t01-marker"), 5.0)))

    # RESULT rc=0 is sent by the agent once the child reaps; the stream may
    # deliver DATA then RESULT in one recv, so match on type alone first.
    checks.append(("RESULT frame after command",
                   rec.wait_until(lambda fs: any(t == FRAME_RESULT for t, _ in fs),
                                  5.0)))

    send_frame(conn, FRAME_DATA, "sleep 3; echo should-not-appear-zzz")
    time.sleep(0.4)
    send_frame(conn, FRAME_EXIT, "abort")
    checks.append(("aborted command killed (rc=137)",
                   rec.wait_until(result_rc(137), 8.0)))
    checks.append(("aborted command produced no output",
                   not rec.wait_until(data_has("should-not-appear-zzz"), 3.0)))

    send_frame(conn, FRAME_EXIT, "operator exit")
    time.sleep(0.3)
    ok = all(c[1] for c in checks) and rec.error is None
    print("[%s] AUTO RESULT %s" % (ts(), "PASS" if ok else "FAIL"), flush=True)
    for name, good in checks:
        print("    %-34s %s" % (name, "ok" if good else "FAIL"), flush=True)
    if rec.error:
        print("    link error: %s" % rec.error, flush=True)
    return ok


def interactive(conn):
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        line = line.strip()
        if not line:
            continue
        if line == ":exit":
            send_frame(conn, FRAME_EXIT, "operator exit")
        elif line == ":abort":
            send_frame(conn, FRAME_EXIT, "abort")
        elif line == ":hb":
            send_frame(conn, FRAME_HB)
        elif line == ":killfile":
            open("/tmp/.kill", "w").close()
            print("[%s] created /tmp/.kill" % ts(), flush=True)
        else:
            send_frame(conn, FRAME_DATA, line)
            print("[%s] --> DATA: %s" % (ts(), line), flush=True)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", default="127.0.0.1:4444")
    ap.add_argument("--auto", action="store_true",
                    help="scripted end-to-end check instead of stdin")
    ap.add_argument("--watch", type=float, default=0.0,
                    help="passively log frames for N seconds, then close and exit")
    args = ap.parse_args()

    host, _, port = args.listen.partition(":")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(5)
    print("[%s] listening on %s:%s" % (ts(), host, port), flush=True)

    try:
        while True:
            srv.settimeout(1.0)
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            print("[%s] connection from %s:%d" % (ts(), addr[0], addr[1]), flush=True)
            conn.settimeout(120.0)
            try:
                if args.auto:
                    return 0 if auto_session(conn) else 1
                if args.watch:
                    rec = Recorder(conn)
                    rec.start()
                    time.sleep(args.watch)
                    print("[%s] watch window over, closing link" % ts(), flush=True)
                    return 0
                interactive(conn)
            except (ConnectionResetError, BrokenPipeError) as e:
                print("[%s] link closed: %s" % (ts(), e), flush=True)
            finally:
                conn.close()
            if args.auto:
                print("[%s] agent reconnected after clean close" % ts(), flush=True)
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


if __name__ == "__main__":
    sys.exit(main())
