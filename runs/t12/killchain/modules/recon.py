"""RECON: nmap wrapper for port + service fingerprinting, with a fixture mode."""

from __future__ import annotations

import shlex
import subprocess
import xml.etree.ElementTree as ET

from ..errors import ModuleError
from .base import ModuleContext, StageModule


class ReconModule(StageModule):
    stage = "RECON"
    name = "recon-nmap"

    def _mode(self) -> str:
        return self.cfg.get("mode", "mock")

    def validate(self) -> None:
        mode = self._mode()
        if mode not in ("mock", "nmap"):
            raise ModuleError(f"recon.mode must be 'mock' or 'nmap', got {mode!r}")

    def _command(self, target: str) -> list:
        rate = str(self.cfg.get("max_rate", 200))
        args = ["nmap", "-Pn", "-sV", "-T3", "--max-rate", rate, "-oX", "-"]
        args += shlex.split(self.cfg.get("nmap_args") or "")
        args.append(target)
        return args

    # ------------------------------------------------------------------ plan
    def plan(self, ctx: ModuleContext) -> dict:
        mode = self._mode()
        return {
            "stage": self.stage,
            "module": self.name,
            "mode": mode,
            "target": ctx.target,
            "command": self._command(ctx.target) if mode == "nmap" else None,
            "fixture": self.cfg.get("fixture") if mode == "mock" else None,
            "note": "dry-run: no nmap process, no network traffic",
        }

    # ------------------------------------------------------------------- run
    def run(self, ctx: ModuleContext) -> dict:
        ctx.check("recon:start")
        mode = self._mode()
        if mode == "mock":
            result = self._from_fixture(ctx.target)
        else:
            if not ctx.allow_network:
                raise ModuleError("recon.mode=nmap requires --allow-network")
            result = self._nmap(ctx)
        ctx.artifacts.write_json("recon", "result.json", result)
        return result

    def _from_fixture(self, target: str) -> dict:
        data = self.fixture(self.cfg.get("fixture", "fixtures/recon.json"))
        hosts = data.get("hosts") or []
        if not hosts:
            raise ModuleError("recon fixture contains no hosts")
        entry = next((h for h in hosts if h.get("host") == target), None)
        if entry is None:
            entry = dict(hosts[0])
            entry["host"] = target
        ports = []
        for item in entry.get("ports", []):
            if item.get("state", "open") != "open":
                continue
            ports.append(
                {
                    "port": int(item["port"]),
                    "proto": item.get("proto", "tcp"),
                    "service": item.get("service", "unknown"),
                    "product": item.get("product", ""),
                    "version": item.get("version", ""),
                }
            )
        ports.sort(key=lambda p: p["port"])
        open_ports = [p["port"] for p in ports]
        return {
            "target": target,
            "source": f"fixture:{self.resolve(self.cfg.get('fixture', 'fixtures/recon.json')).name}",
            "os": entry.get("os"),
            "hosts": [
                {
                    "host": target,
                    "os": entry.get("os"),
                    "open_ports": open_ports,
                    "services": ports,
                }
            ],
            "open_ports": open_ports,
            "services": ports,
            "smb": 445 in open_ports,
        }

    def _nmap(self, ctx: ModuleContext) -> dict:
        cmd = self._command(ctx.target)
        timeout = int(self.cfg.get("timeout", 120))
        ctx.log.info(self.stage, "running nmap", command=" ".join(cmd), timeout=timeout)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise ModuleError("nmap not found; install it or set recon.mode=mock") from exc
        except subprocess.TimeoutExpired as exc:
            raise ModuleError(f"nmap exceeded {timeout}s timeout") from exc
        ctx.check("recon:nmap-done")
        if proc.returncode != 0:
            raise ModuleError(f"nmap exited {proc.returncode}: {proc.stderr.strip()[:300]}")
        ctx.artifacts.write_text("recon", "nmap.xml", proc.stdout)
        try:
            root = ET.fromstring(proc.stdout)
        except ET.ParseError as exc:
            raise ModuleError(f"cannot parse nmap XML: {exc}") from exc

        hosts = []
        for host in root.findall("host"):
            addr = host.find("address")
            ip = addr.get("addr") if addr is not None else ctx.target
            services = []
            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port.find("service")
                services.append(
                    {
                        "port": int(port.get("portid")),
                        "proto": port.get("protocol", "tcp"),
                        "service": (svc.get("name") if svc is not None else "unknown") or "unknown",
                        "product": (svc.get("product") if svc is not None else "") or "",
                        "version": (svc.get("version") if svc is not None else "") or "",
                    }
                )
            services.sort(key=lambda p: p["port"])
            open_ports = [p["port"] for p in services]
            hosts.append({"host": ip, "open_ports": open_ports, "services": services})
        if not hosts:
            raise ModuleError("nmap returned no hosts")
        primary = hosts[0]
        return {
            "target": ctx.target,
            "source": "nmap",
            "hosts": hosts,
            "open_ports": primary["open_ports"],
            "services": primary["services"],
            "smb": 445 in primary["open_ports"],
        }
