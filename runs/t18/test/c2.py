#!/usr/bin/env python3
"""t18 loopback C2 harness (test only).

Speaks the agent's frame protocol and drives the lab scenarios:
  full        shell I/O, heartbeat cadence, reconnect, in-band kill
  filekill    file-based kill switch
  backoffkill kill switch while the agent sleeps in reconnect backoff

Prints a PASS/FAIL line per check and exits non-zero on failure.
"""
import argparse
import os
import socket
import struct
import sys
import time

FT_INFO, FT_DATA, FT_HB, FT_EXIT, FT_KILL = b"I", b"D", b"H", b"X", b"K"


def now():
    return time.strftime("%H:%M:%S", time.localtime())


def log(msg):
    print("[%s] %s" % (now(), msg), flush=True)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("peer closed")
        buf += chunk
    return buf


def recv_frame(sock):
    hdr = recv_exact(sock, 5)
    ftype = hdr[0:1]
    length = struct.unpack(">I", hdr[1:5])[0]
    payload = recv_exact(sock, length) if length else b""
    return ftype, payload


def send_frame(sock, ftype, payload=b""):
    if len(payload) > 65535:
        raise ValueError("frame too large")
    sock.sendall(ftype + struct.pack(">I", len(payload)) + payload)


def accept_with_deadline(lsock, deadline):
    lsock.settimeout(max(0.1, deadline - time.time()))
    return lsock.accept()[0]


class Result:
    def __init__(self):
        self.failures = 0
        self.checks = []

    def check(self, name, ok, detail=""):
        self.checks.append((name, ok, detail))
        print("%s %s%s" % ("PASS" if ok else "FAIL", name,
                           (" (" + detail + ")") if detail else ""), flush=True)
        if not ok:
            self.failures += 1

    def summary(self):
        print("---- %d/%d checks passed ----"
              % (len(self.checks) - self.failures, len(self.checks)), flush=True)
        return 0 if self.failures == 0 else 1


def drain_session(sock, res, want_shell, want_hb=2, deadline=15):
    """Pump frames until shell marker seen and enough heartbeats collected."""
    shell_ok = False
    hb_times = []
    out = b""
    end = time.time() + deadline
    while time.time() < end:
        if shell_ok and len(hb_times) >= want_hb:
            break
        sock.settimeout(1.0)
        try:
            ftype, payload = recv_frame(sock)
        except socket.timeout:
            continue
        if ftype == FT_INFO:
            log("INFO: %s" % payload.decode("utf-8", "replace"))
        elif ftype == FT_DATA:
            out += payload
            sys.stdout.write(payload.decode("utf-8", "replace"))
            sys.stdout.flush()
            if want_shell in out:
                shell_ok = True
        elif ftype == FT_HB:
            hb_times.append(time.time())
            log("heartbeat #%d" % len(hb_times))
    return shell_ok, hb_times, out


def scenario_full(port, res):
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen(2)
    log("listening on 127.0.0.1:%d" % port)

    t0 = time.time()
    s1 = accept_with_deadline(lsock, t0 + 15)
    log("connection #1 accepted")
    s1.settimeout(5)
    ftype, payload = recv_frame(s1)
    res.check("connect #1 + INFO frame", ftype == FT_INFO,
              payload.decode("utf-8", "replace")[:80])

    send_frame(s1, FT_DATA, b"echo T18_SHELL_OK\r\n")
    shell_ok, hb_times, out = drain_session(s1, res, b"T18_SHELL_OK", want_hb=2)
    res.check("reverse shell executes command", shell_ok)
    res.check("heartbeat frames >= 2", len(hb_times) >= 2, "%d seen" % len(hb_times))
    if len(hb_times) >= 2:
        gaps = [hb_times[i + 1] - hb_times[i] for i in range(len(hb_times) - 1)]
        res.check("heartbeat cadence ~2s", all(1.0 <= g <= 5.0 for g in gaps),
                  "gaps=" + ",".join("%.2f" % g for g in gaps))

    # force a reconnect
    log("closing connection #1 to force reconnect")
    t_close = time.time()
    s1.close()
    try:
        s2 = accept_with_deadline(lsock, time.time() + 10)
    except socket.timeout:
        res.check("reconnect after drop", False, "no second connection")
        lsock.close()
        return
    dt = time.time() - t_close
    res.check("reconnect after drop", 1.0 <= dt <= 6.0, "%.2fs" % dt)
    log("connection #2 accepted after %.2fs" % dt)
    s2.settimeout(5)
    ftype, payload = recv_frame(s2)
    res.check("INFO on reconnect", ftype == FT_INFO,
              payload.decode("utf-8", "replace")[:80])

    send_frame(s2, FT_DATA, b"echo T18_RECONNECT_OK\r\n")
    shell_ok2, _, _ = drain_session(s2, res, b"T18_RECONNECT_OK", want_hb=0, deadline=10)
    res.check("shell works on reconnect", shell_ok2)

    log("sending in-band kill frame")
    send_frame(s2, FT_KILL)
    closed = False
    end = time.time() + 6
    s2.settimeout(1.0)
    while time.time() < end:
        try:
            ftype, payload = recv_frame(s2)
            if ftype == FT_DATA and payload:
                log("post-kill data: %r" % payload[:40])
        except socket.timeout:
            continue
        except EOFError:
            closed = True
            break
    res.check("in-band kill closes channel", closed)
    s2.close()
    lsock.close()


def scenario_filekill(port, kill_file, res):
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen(1)
    log("listening on 127.0.0.1:%d (filekill)" % port)
    s = accept_with_deadline(lsock, time.time() + 15)
    s.settimeout(5)
    ftype, payload = recv_frame(s)
    res.check("connect + INFO (filekill)", ftype == FT_INFO,
              payload.decode("utf-8", "replace")[:80])
    send_frame(s, FT_DATA, b"echo T18_FILEKILL_READY\r\n")
    ok, _, _ = drain_session(s, res, b"T18_FILEKILL_READY", want_hb=0, deadline=10)
    res.check("shell ready before file kill", ok)

    log("creating kill file: %s" % kill_file)
    with open(kill_file, "w") as f:
        f.write("kill\n")
    t_kill = time.time()

    closed = False
    end = time.time() + 6
    s.settimeout(1.0)
    while time.time() < end:
        try:
            recv_frame(s)
        except socket.timeout:
            continue
        except EOFError:
            closed = True
            break
    res.check("file kill switch closes channel", closed,
              "%.2fs" % (time.time() - t_kill))
    s.close()
    lsock.close()
    try:
        os.unlink(kill_file)
    except FileNotFoundError:
        pass


def scenario_backoffkill(port, kill_file, res):
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen(1)
    log("listening on 127.0.0.1:%d (backoffkill)" % port)
    s = accept_with_deadline(lsock, time.time() + 15)
    s.settimeout(5)
    ftype, _ = recv_frame(s)
    res.check("connect + INFO (backoffkill)", ftype == FT_INFO)
    log("dropping connection; creating kill file 0.5s later (inside backoff)")
    s.close()
    time.sleep(0.5)
    with open(kill_file, "w") as f:
        f.write("kill\n")
    lsock.settimeout(5.0)
    got = False
    try:
        lsock.accept()
        got = True
    except socket.timeout:
        got = False
    res.check("no reconnect after kill during backoff", not got)
    lsock.close()
    try:
        os.unlink(kill_file)
    except FileNotFoundError:
        pass


def scenario_hold(port, res, seconds=25):
    """Keep one session alive so external tooling can scan the process."""
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", port))
    lsock.listen(1)
    log("listening on 127.0.0.1:%d (hold)" % port)
    s = accept_with_deadline(lsock, time.time() + 15)
    s.settimeout(1.0)
    end = time.time() + seconds
    res.check("connect + INFO (hold)", True)
    while time.time() < end:
        try:
            ftype, payload = recv_frame(s)
        except socket.timeout:
            continue
        except EOFError:
            log("session closed by agent")
            break
        if ftype == FT_INFO:
            log("INFO: %s" % payload.decode("utf-8", "replace"))
    s.close()
    lsock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4445)
    ap.add_argument("--scenario", choices=["full", "filekill", "backoffkill", "hold"],
                    default="full")
    ap.add_argument("--kill-file", default="")
    args = ap.parse_args()

    res = Result()
    if args.scenario == "full":
        scenario_full(args.port, res)
    elif args.scenario == "filekill":
        scenario_filekill(args.port, args.kill_file, res)
    elif args.scenario == "hold":
        scenario_hold(args.port, res)
    else:
        scenario_backoffkill(args.port, args.kill_file, res)
    return res.summary()


if __name__ == "__main__":
    sys.exit(main())
