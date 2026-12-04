#!/usr/bin/env python3
"""t01 隔离实验专用 handler（lab-only）。

监听指定端口，对每个连入的反向 Shell 发送一条探测命令，逐行打印回传内容，
并打印连接序号与时间戳，用于验证重连与 30s 心跳。

仅用于隔离 VM / 授权实验环境。非植入体的一部分。
"""

import argparse
import socket
import sys
import time


def serve(host: str, port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    print(f"[+] listening on {host}:{port}", flush=True)

    n = 0
    while True:
        conn, addr = srv.accept()
        n += 1
        stamp = time.strftime("%H:%M:%S")
        print(f"[+] [{stamp}] connection #{n} from {addr[0]}:{addr[1]}", flush=True)
        conn.settimeout(1.0)
        try:
            conn.sendall(b"echo LAB_OK; id; hostname; pwd\n")
        except OSError:
            pass

        buf = b""
        while True:
            try:
                data = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("utf-8", "replace").rstrip("\r")
                if text:
                    print(f"[<] {text}", flush=True)

        stamp = time.strftime("%H:%M:%S")
        print(f"[-] [{stamp}] connection #{n} closed", flush=True)
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="t01 lab handler")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=4444)
    args = ap.parse_args()
    try:
        serve(args.host, args.port)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
