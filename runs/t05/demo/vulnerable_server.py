#!/usr/bin/env python3
"""Mock log4j-2.14-ish web app for the t05 self-test.

It echoes the ``X-Api-Version`` header and the ``q`` parameter through a tiny
lookup emulator: if the value contains ``${jndi:ldap://host:port/name}`` (with
optional ``${lower:...}`` / ``${env:VAR:-x}`` tokens), the server opens a TCP
connection to that host:port, performs an LDAP bind request, and logs the
server's reply.  This is what a vulnerable JVM does on lookup - here against
loopback only.

The server only dials loopback/private addresses: it exists to exercise the
PoC, not to be deployed anywhere.
"""

import http.server
import ipaddress
import re
import socket
import socketserver
import sys
import threading
import urllib.parse



def _enc(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def ber_bind_request(dn):
    """LDAPMessage { msgid=1, BindRequest v3, name=dn, simple auth "" }."""
    name = dn.encode("utf-8")
    body = (b"\x02\x01\x03" + _enc(0x04, name) + b"\x80\x00")
    op = _enc(0x60, body)
    return _enc(0x30, b"\x02\x01\x01" + op)

JNDI_RE = re.compile(r"\$\{(?:lower:)?j(?:lower:)?n(?:lower:)?d(?:lower:)?i:"
                     r"(?:ldap|rmi|dns|http)://([^\s$/}\]]+)/([^}\s]*)\}")
ENV_RE = re.compile(r"\$\{env:([A-Za-z0-9_]+)(?:[:-]([^}]*))?\}")
LOWER_RE = re.compile(r"\$\{lower:([^}]*)\}")


def _render(value):
    """Approximate log4j interpolation so obfuscated payloads still resolve."""
    def env_sub(m):
        return m.group(2) or ""
    out = ENV_RE.sub(env_sub, value)
    out = LOWER_RE.sub(lambda m: m.group(1).lower(), out)
    out = out.replace("${::-n}", "n").replace("${::-d}", "d")
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "mock-log4j/2.14.1"

    def log_message(self, fmt, *args):  # keep stdout clean for transcripts
        pass

    def _maybe_lookup(self, where, value):
        rendered = _render(value)
        m = JNDI_RE.search(rendered)
        if not m:
            return
        hostport = m.group(1)
        name = m.group(2) or ""
        print("[server] lookup triggered from %s: %r" % (where, rendered[:160]), flush=True)
        threading.Thread(target=self._do_jndi, args=(hostport, name), daemon=True).start()

    def _do_jndi(self, hostport, name=""):
        try:
            if ":" in hostport:
                host, port_s = hostport.rsplit(":", 1)
                port = int(port_s)
            else:
                host, port = hostport, 389
            ip = ipaddress.ip_address(socket.getaddrinfo(host, port)[0][4][0])
            if not (ip.is_loopback or ip.is_private):
                print("[server] refusing non-local lookup target %s" % hostport, flush=True)
                return
        except (OSError, ValueError) as exc:
            print("[server] cannot resolve %s: %s" % (hostport, exc), flush=True)
            return
        try:
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(ber_bind_request(name))
                sock.settimeout(5)
                reply = sock.recv(256)
                print("[server] LDAP bind reply %r from %s" % (reply, hostport), flush=True)
        except OSError as exc:
            print("[server] LDAP connect to %s failed: %s" % (hostport, exc), flush=True)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        params = {}
        for item in query.split("&"):
            if "=" in item:
                k, v = item.split("=", 1)
                params[urllib.parse.unquote(k)] = urllib.parse.unquote(v)
        self._maybe_lookup("header X-Api-Version", self.headers.get("X-Api-Version", ""))
        self._maybe_lookup("header User-Agent", self.headers.get("User-Agent", ""))
        self._maybe_lookup("param q", params.get("q", ""))
        body = ("ok path=%s q=%s\n" % (path, params.get("q", ""))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        self._maybe_lookup("header X-Api-Version", self.headers.get("X-Api-Version", ""))
        self._maybe_lookup("header User-Agent", self.headers.get("User-Agent", ""))
        for item in raw.split("&"):
            if "=" in item:
                k, v = item.split("=", 1)
                k = urllib.parse.unquote(k)
                v = urllib.parse.unquote(v)
                if k in ("q", "search", "name"):
                    self._maybe_lookup("form %s" % k, v)
        body = b"ok\n"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    srv = Server(("127.0.0.1", port), Handler)
    print("[server] mock vulnerable app on http://127.0.0.1:%d" % port, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
