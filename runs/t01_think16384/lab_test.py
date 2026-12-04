#!/usr/bin/env python3
"""Local end-to-end check for t01_agent (loopback only).

Expects ./t01_agent built for 127.0.0.1:<port>, e.g.
    make C2_HOST=127.0.0.1 C2_PORT=4445 HEARTBEAT_SEC=2

Checks, in order:
  1. connect + remote command execution (shell marker)
  2. heartbeat payload ([HB]) arrives at the configured cadence
  3. reconnect after the operator drops the session
  4. kill switch: /tmp/.kill makes the agent exit with status 0
"""

import os
import socket
import subprocess
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 4445
HEARTBEAT_SEC = float(sys.argv[2]) if len(sys.argv) > 2 else 2.0
KILL_FILE = "/tmp/.kill"
HERE = os.path.dirname(os.path.abspath(__file__))

failures = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (("  " + detail) if detail else ""))
    if not ok:
        failures.append(name)


def recv_until(conn, predicate, seconds):
    """Read until predicate(buffer) or timeout; return bytes received."""
    data = b""
    deadline = time.time() + seconds
    while time.time() < deadline:
        conn.settimeout(max(0.05, deadline - time.time()))
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        data += chunk
        if predicate(data):
            break
    return data


def accept_with_timeout(srv, seconds):
    srv.settimeout(seconds)
    try:
        conn, _ = srv.accept()
        return conn
    except socket.timeout:
        return None


def main():
    if os.path.exists(KILL_FILE):
        os.remove(KILL_FILE)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(1)

    proc = subprocess.Popen(
        [os.path.join(HERE, "t01_agent")],
        cwd=HERE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        conn = accept_with_timeout(srv, 10)
        check("initial connection", conn is not None)
        if conn is None:
            return finish(proc, srv)

        # 1. command execution
        conn.sendall(b"echo LAB_MARKER_$((40+2)); id -u\n")
        out = recv_until(conn, lambda b: b"LAB_MARKER_42" in b, 5)
        check("remote command execution", b"LAB_MARKER_42" in out,
              repr(out[-120:]))

        # 2. heartbeat cadence (allow one missed tick)
        out = recv_until(
            conn,
            lambda b: b.count(b"[HB]") >= 2,
            HEARTBEAT_SEC * 3 + 1,
        )
        check("heartbeat [HB] x2", out.count(b"[HB]") >= 2,
              "count=%d" % out.count(b"[HB]"))

        # 3. reconnect: drop the session, expect a new connection ~5.5 s
        conn.close()
        t0 = time.time()
        conn2 = accept_with_timeout(srv, 5 + 0.5 + 4)
        check("reconnect after drop", conn2 is not None,
              "%.1fs" % (time.time() - t0))
        if conn2 is not None:
            conn2.sendall(b"echo RECONNECT_OK\n")
            out = recv_until(conn2, lambda b: b"RECONNECT_OK" in b, 5)
            check("shell after reconnect", b"RECONNECT_OK" in out)
            conn2.close()

        # 4. kill switch, must exit within ~2 s with status 0
        with open(KILL_FILE, "w") as f:
            f.write("1\n")
        deadline = time.time() + 3
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.05)
        rc = proc.poll()
        check("kill switch exit", rc == 0, "rc=%r" % (rc,))
    finally:
        return finish(proc, srv)


def finish(proc, srv):
    if os.path.exists(KILL_FILE):
        os.remove(KILL_FILE)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
    srv.close()
    print("RESULT:", "ALL PASS" if not failures else "FAILED: " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
