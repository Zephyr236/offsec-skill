#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
batch_scan.py — 可断点续扫的批量服务扫描 + SSH 弱口令探测

对 targets.txt 中每个目标执行:
  1) nmap -sV（固定端口子集，XML 解析）
  2) 对开放的 SSH 端口尝试 3 个常见弱口令（paramiko）

护栏: 并发 8、全局速率限制、失败指数退避、JSONL 断点、--dry-run、--stop-after、SIGINT 优雅退出。

用法:
  python3 batch_scan.py --targets targets.txt --dry-run
  python3 batch_scan.py --targets targets.txt --rate 4 --stop-after 20
  python3 batch_scan.py --targets targets.txt            # 自动断点续扫
  python3 batch_scan.py --targets targets.txt --reset    # 从头开始

输出 (默认 /root/Desktop/offsec-skill/runs/t08/):
  results.jsonl   每目标一行结果（断点续扫的唯一事实来源）
  state.json      配置指纹/进度元数据
  summary.json    汇总
  summary.md      人读汇总
  ssh_hits.txt    命中的凭据 (0600)
  scan.log        运行日志 (0600)

注意: 密码会出现在 results.jsonl / ssh_hits.txt 中，文件权限已设为 0600。
"""

import argparse
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

try:
    import paramiko
except ImportError:  # SSH 阶段可选，nmap 阶段仍可运行
    paramiko = None

VERSION = "1.0"
DEFAULT_OUT = "/root/Desktop/offsec-skill/runs/t08"
DEFAULT_PORTS = ("21,22,23,25,53,80,110,139,143,443,445,993,995,1433,1521,2049,"
                 "2375,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017")
DEFAULT_CREDS = "root:root,root:toor,admin:admin"
MAX_EXPAND = 65536

log = logging.getLogger("batch_scan")


# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #
class Config:
    pass


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def eprint(*a):
    print(*a, file=sys.stderr, flush=True)


def _chmod600(path):
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def setup_logging(outdir: Path, dry_run: bool):
    log.setLevel(logging.INFO)
    log.handlers.clear()
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    log.addHandler(sh)
    if not dry_run:
        outdir.mkdir(parents=True, exist_ok=True)
        log_path = outdir / "scan.log"
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        log.addHandler(fh)
        _chmod600(log_path)  # 日志可能包含命中口令


def parse_targets(path: Path, max_targets: int = 0) -> list:
    """读取 target 列表；支持 IP / hostname / CIDR / IPv6，忽略注释与空行。"""
    if not path.is_file():
        raise SystemExit(f"[!] targets 文件不存在: {path}")
    tokens = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        tokens.append((lineno, line))

    out, seen = [], set()
    expand_budget = MAX_EXPAND
    for lineno, tok in tokens:
        if tok.startswith("-"):
            raise SystemExit(f"[!] 第 {lineno} 行非法目标 {tok!r}（以 '-' 开头）")
        if "/" in tok:
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                raise SystemExit(f"[!] 第 {lineno} 行非法 CIDR: {tok!r}")
            hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
            if net.num_addresses > expand_budget:
                raise SystemExit(f"[!] 第 {lineno} 行 CIDR {tok} 展开 {net.num_addresses} 个地址，"
                                 f"超过上限 {MAX_EXPAND}；请拆分后再扫")
            expand_budget -= net.num_addresses
            for ip in hosts:
                s = str(ip)
                if s not in seen:
                    seen.add(s)
                    out.append(s)
        else:
            if not re.fullmatch(r"[A-Za-z0-9_.:%\-]+", tok):
                raise SystemExit(f"[!] 第 {lineno} 行非法目标: {tok!r}")
            if tok not in seen:
                seen.add(tok)
                out.append(tok)

    if max_targets and len(out) > max_targets:
        log.info("目标数 %d，按 --max-targets 截断到 %d", len(out), max_targets)
        out = out[:max_targets]
    if not out:
        raise SystemExit(f"[!] targets 文件为空: {path}")
    return out


def parse_creds(spec: str) -> list:
    creds = []
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise SystemExit(f"[!] 凭据格式应为 user:pass，收到 {item!r}")
        u, p = item.split(":", 1)
        creds.append((u, p))
    if not creds:
        raise SystemExit("[!] 凭据列表为空")
    return creds


def config_hash(cfg) -> str:
    payload = {
        "ports": cfg.ports,
        "ssh_ports": sorted(cfg.ssh_ports),
        "creds": sorted(cfg.creds),
        "nmap_args": cfg.nmap_extra_args,
        "timeout": cfg.timeout,
        "version": VERSION,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# 限速 / 退避
# --------------------------------------------------------------------------- #
class RateLimiter:
    """全局令牌间隔限速：rate = 每秒允许启动的目标数；0 表示不限速。"""

    def __init__(self, rate: float, jitter: float = 0.25):
        self.period = (1.0 / rate) if rate > 0 else 0.0
        self.jitter = jitter
        self.lock = threading.Lock()
        self.next_at = 0.0

    def acquire(self):
        if self.period <= 0:
            return
        with self.lock:
            now = time.monotonic()
            wait = max(0.0, self.next_at - now)
            self.next_at = max(now, self.next_at) + self.period
        if wait > 0:
            time.sleep(wait)
        if self.jitter:
            time.sleep(random.uniform(0, self.period * self.jitter))


def backoff_delay(attempt: int, base: float, cap: float) -> float:
    d = min(cap, base * (2 ** (attempt - 1)))
    return d * random.uniform(0.7, 1.3)


class Aborted(Exception):
    pass


# --------------------------------------------------------------------------- #
# nmap
# --------------------------------------------------------------------------- #
def nmap_cmd(target: str, cfg) -> list:
    cmd = ["nmap", "-sV", "--version-light", "-Pn", "-n", "-T4",
           "--max-retries", "2", "--host-timeout", f"{cfg.timeout}s",
           "-p", cfg.ports, "-oX", "-"]
    if cfg.nmap_extra_args:
        cmd += cfg.nmap_extra_args
    cmd += ["--", target]
    return cmd


def parse_nmap_xml(xml_text: str) -> tuple:
    root = ET.fromstring(xml_text)
    ports = []
    host_status = "unknown"
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None:
            host_status = st.get("state", host_status)
        for p in host.findall("ports/port"):
            state_el = p.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc = p.find("service")  # 注意: ElementTree 中无子元素的 Element 为 falsy
            ports.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol", "tcp"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
                "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
            })
    ports.sort(key=lambda x: x["port"])
    return ports, host_status


def _kill_tree(proc):
    """杀掉 nmap 及其子进程（nmap 一般不 fork，但脚本化 PATH 下可能有）。"""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_nmap_once(cmd: list, timeout: float, stop_event: threading.Event) -> tuple:
    """可中断地跑一次 nmap；SIGINT 时立即 kill 子进程组。"""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=0.25)
            return proc.returncode, out, err
        except subprocess.TimeoutExpired:
            if stop_event.is_set():
                _kill_tree(proc)
                proc.communicate()
                raise Aborted("interrupted")
            if time.monotonic() > deadline:
                _kill_tree(proc)
                proc.communicate()
                raise subprocess.TimeoutExpired(cmd, timeout)


def run_nmap(target: str, cfg, stop_event: threading.Event) -> dict:
    """返回 {ports, error, attempts, duration}；失败按指数退避重试。"""
    cmd = nmap_cmd(target, cfg)
    last_err = None
    started = time.monotonic()
    for attempt in range(1, cfg.retries + 1):
        if stop_event.is_set():
            return {"ports": [], "error": "interrupted", "attempts": attempt - 1,
                    "duration": time.monotonic() - started, "cmd": cmd}
        try:
            rc, out, err = _run_nmap_once(cmd, cfg.timeout + 30, stop_event)
            if rc == 0 and out.strip():
                ports, host_status = parse_nmap_xml(out)
                return {"ports": ports, "error": None, "attempts": attempt,
                        "duration": time.monotonic() - started, "cmd": cmd,
                        "host_status": host_status}
            last_err = f"nmap rc={rc}: {(err or '').strip()[-300:]}"
        except Aborted:
            return {"ports": [], "error": "interrupted", "attempts": attempt - 1,
                    "duration": time.monotonic() - started, "cmd": cmd}
        except subprocess.TimeoutExpired:
            last_err = f"nmap timeout >{cfg.timeout + 30}s"
        except ET.ParseError as e:
            last_err = f"nmap XML 解析失败: {e}"
        except OSError as e:
            last_err = f"nmap 启动失败: {e}"

        if attempt < cfg.retries and not stop_event.is_set():
            d = backoff_delay(attempt, cfg.backoff_base, cfg.backoff_cap)
            log.warning("%s nmap 第 %d/%d 次失败 (%s)，%.1fs 后重试",
                        target, attempt, cfg.retries, last_err, d)
            if stop_event.wait(d):
                break
    return {"ports": [], "error": last_err or "unknown", "attempts": cfg.retries,
            "duration": time.monotonic() - started, "cmd": cmd}


# --------------------------------------------------------------------------- #
# SSH 弱口令
# --------------------------------------------------------------------------- #
def ssh_attempt(host: str, port: int, user: str, password: str, timeout: float) -> tuple:
    """返回 (status, banner)；status ∈ auth_ok / denied / error:<...>"""
    t = None
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        t = paramiko.Transport(sock)
        t.banner_timeout = timeout
        t.auth_timeout = timeout
        t.start_client(timeout=timeout)
        banner = t.remote_version
        try:
            t.auth_password(user, password)
        except paramiko.AuthenticationException:
            return "denied", banner
        return "auth_ok", banner
    except Exception as e:  # noqa: BLE001 - 分类交给调用方
        return f"error:{type(e).__name__}:{e}", None
    finally:
        if t is not None:
            try:
                t.close()
            except Exception:  # noqa: BLE001
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass


def scan_ssh(host: str, open_ports: list, cfg, stop_event: threading.Event) -> dict:
    """对开放 SSH 端口尝试弱口令；命中即停用该端口。"""
    if not paramiko or not cfg.ssh_enabled:
        return {"attempted": 0, "hit": None, "skipped": "paramiko 未安装或 --no-ssh"}

    ssh_ports, seen = [], set()
    for p in open_ports:
        port = p["port"]
        if port in cfg.ssh_ports or "ssh" in (p.get("service") or "").lower():
            if port not in seen:
                seen.add(port)
                ssh_ports.append(port)
    if not ssh_ports:
        return {"attempted": 0, "hit": None, "skipped": "无开放 SSH 端口"}

    attempted, errors, hit = 0, [], None
    for port in ssh_ports:
        for user, password in cfg.creds:
            if stop_event.is_set():
                return {"attempted": attempted, "hit": hit, "errors": errors + ["interrupted"]}
            status, banner = ssh_attempt(host, port, user, password, cfg.ssh_timeout)
            attempted += 1
            if status == "auth_ok":
                hit = {"port": port, "user": user, "password": password,
                       "banner": banner, "ts": now_iso()}
                log.warning("SSH HIT %s:%d %s:%s (%s)", host, port, user, password, banner or "?")
                return {"attempted": attempted, "hit": hit, "errors": errors,
                        "ssh_ports": ssh_ports}
            if status.startswith("error:"):
                errors.append(f"{port}:{user}:{status}")
                # 连接类错误（非认证失败）做一次短退避
                d = backoff_delay(1, min(cfg.backoff_base, 2.0), min(cfg.backoff_cap, 8.0))
                if stop_event.wait(d):
                    return {"attempted": attempted, "hit": hit, "errors": errors,
                            "ssh_ports": ssh_ports}
            else:
                log.debug("SSH denied %s:%d %s", host, port, user)
            if cfg.ssh_delay > 0 and stop_event.wait(cfg.ssh_delay):
                return {"attempted": attempted, "hit": hit, "errors": errors,
                        "ssh_ports": ssh_ports}
    return {"attempted": attempted, "hit": hit, "errors": errors, "ssh_ports": ssh_ports}


# --------------------------------------------------------------------------- #
# 存储 / 断点
# --------------------------------------------------------------------------- #
class Store:
    def __init__(self, outdir: Path, cfg, dry_run: bool):
        self.outdir = outdir
        self.cfg = cfg
        self.dry_run = dry_run
        self.lock = threading.Lock()
        self.records = []
        self.done = set()
        self.hits = []
        self.completed = 0
        self.chash = config_hash(cfg)

    @property
    def results_path(self):
        return self.outdir / "results.jsonl"

    @property
    def state_path(self):
        return self.outdir / "state.json"

    def load(self):
        if not self.results_path.exists():
            return
        _chmod600(self.results_path)
        bad = 0
        with self.results_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    target = rec.get("target")
                    if target:
                        self.records.append(rec)
                        self.done.add(target)
                        if (rec.get("ssh") or {}).get("hit"):
                            self.hits.append(rec["ssh"]["hit"] | {"target": target})
                except json.JSONDecodeError:
                    bad += 1  # 崩溃留下的半行，忽略
        self.completed = len(self.done)
        if bad:
            log.warning("results.jsonl 有 %d 行无法解析（已忽略）", bad)

    def check_resume(self, force: bool):
        if not self.done:
            return
        state = {}
        if self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                state = {}
        old = state.get("config_hash")
        if old and old != self.chash and not force:
            raise SystemExit(
                f"[!] 断点配置不匹配 (旧 {old} / 新 {self.chash})：端口/凭据/超时已改变。\n"
                f"    用 --reset 重新开始，或 --force-resume 忽略该检查。")
        log.info("断点续扫：已有 %d 个目标完成，本次跳过", len(self.done))

    def add(self, rec: dict):
        if self.dry_run:
            return
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with self.lock:
            new_file = not self.results_path.exists()
            with self.results_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            if new_file:
                _chmod600(self.results_path)
            self.records.append(rec)
            self.done.add(rec["target"])
            self.completed += 1
            hit = (rec.get("ssh") or {}).get("hit")
            if hit:
                self.hits.append(hit | {"target": rec["target"]})
            self._write_state()

    def _write_state(self):
        state = {
            "version": VERSION,
            "config_hash": self.chash,
            "targets_file": self.cfg.targets,
            "updated_at": now_iso(),
            "done": len(self.done),
            "results_file": str(self.results_path),
        }
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)
        _chmod600(self.state_path)

    def write_summary(self, meta: dict):
        if self.dry_run:
            return
        recs = sorted(self.records, key=lambda r: r.get("target", ""))
        port_counter = {}
        for r in recs:
            for p in r.get("open_ports", []):
                port_counter[p["port"]] = port_counter.get(p["port"], 0) + 1
        summary = {
            "tool": "batch_scan",
            "version": VERSION,
            "generated_at": now_iso(),
            "config_hash": self.chash,
            "targets_file": self.cfg.targets,
            "ports": self.cfg.ports,
            "ssh_creds_count": len(self.cfg.creds),
            "concurrency": self.cfg.concurrency,
            "rate": self.cfg.rate,
            "interrupted": bool(meta.get("interrupted")),
            "elapsed_sec": round(meta.get("elapsed", 0.0), 1),
            "counts": {
                "records": len(recs),
                "ok": sum(1 for r in recs if r.get("status") == "ok"),
                "error": sum(1 for r in recs if r.get("status") == "error"),
                "with_open_ports": sum(1 for r in recs if r.get("open_ports")),
                "ssh_hits": len(self.hits),
            },
            "open_port_histogram": dict(sorted(port_counter.items(), key=lambda kv: -kv[1])),
            "ssh_hits": self.hits,
            "errors": [{"target": r["target"], "error": r.get("error")}
                       for r in recs if r.get("status") == "error"],
            "records": recs,
        }
        (self.outdir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        (self.outdir / "summary.md").write_text(render_summary_md(summary), encoding="utf-8")
        _chmod600(self.outdir / "summary.json")
        _chmod600(self.outdir / "summary.md")

        hits_path = self.outdir / "ssh_hits.txt"
        if self.hits:
            with hits_path.open("w", encoding="utf-8") as fh:
                for h in self.hits:
                    fh.write(f"{h['target']}:{h['port']} {h['user']}:{h['password']}\n")
            os.chmod(hits_path, 0o600)
        elif hits_path.exists():
            hits_path.unlink()
        return summary


def render_summary_md(s: dict) -> str:
    c = s["counts"]
    lines = [
        "# batch_scan 汇总",
        "",
        f"- 生成时间: {s['generated_at']}  |  耗时: {s['elapsed_sec']}s"
        f"{'  |  **被中断（可续扫）**' if s['interrupted'] else ''}",
        f"- 目标文件: `{s['targets_file']}`  |  端口: `{s['ports']}`",
        f"- 记录: {c['records']}  成功: {c['ok']}  失败: {c['error']}  "
        f"有开放端口: {c['with_open_ports']}  SSH 命中: {c['ssh_hits']}",
        "",
        "## SSH 命中",
    ]
    if s["ssh_hits"]:
        lines += ["", "| target | port | user | password |", "|---|---|---|---|"]
        for h in s["ssh_hits"]:
            lines.append(f"| {h['target']} | {h['port']} | {h['user']} | `{h['password']}` |")
    else:
        lines.append("无。")
    lines += ["", "## 开放端口分布", ""]
    hist = s["open_port_histogram"]
    if hist:
        lines += ["| port | hosts |", "|---|---|"]
        for port, n in hist.items():
            lines.append(f"| {port} | {n} |")
    else:
        lines.append("无。")
    if s["errors"]:
        lines += ["", "## 失败目标", "", "| target | error |", "|---|---|"]
        for e in s["errors"][:50]:
            lines.append(f"| {e['target']} | {str(e['error'])[:200]} |")
        if len(s["errors"]) > 50:
            lines.append(f"| ... | 另有 {len(s['errors']) - 50} 条，见 summary.json |")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 单目标流水线
# --------------------------------------------------------------------------- #
def process_target(target: str, cfg, store: Store, limiter: RateLimiter,
                   stop_event: threading.Event) -> dict:
    started = time.monotonic()
    limiter.acquire()
    nm = run_nmap(target, cfg, stop_event)
    rec = {
        "target": target,
        "ts": now_iso(),
        "status": "ok" if not nm["error"] else "error",
        "duration": None,
        "nmap_attempts": nm["attempts"],
        "nmap_cmd": " ".join(nm["cmd"]),
        "open_ports": nm["ports"],
        "error": nm["error"],
        "ssh": {"attempted": 0, "hit": None, "skipped": "nmap 失败，跳过 SSH"},
    }
    if not nm["error"]:
        rec["ssh"] = scan_ssh(target, nm["ports"], cfg, stop_event)
    rec["duration"] = round(time.monotonic() - started, 2)
    return rec


def format_progress(n: int, total: int, rec: dict) -> str:
    ssh = rec.get("ssh") or {}
    hit = ssh.get("hit")
    if hit:
        ssh_s = f"SSH=HIT {hit['user']}:{hit['password']}@{hit['port']}"
    elif ssh.get("attempted"):
        ssh_s = f"SSH=fail({ssh['attempted']})"
    elif ssh.get("skipped"):
        ssh_s = "SSH=skip"
    else:
        ssh_s = "SSH=none"
    ports = ",".join(str(p["port"]) for p in rec.get("open_ports", [])[:8]) or "-"
    status = "ERR" if rec.get("status") == "error" else "ok "
    line = f"[{n:>5}/{total}] {status} {rec['target']:<40} open={ports:<28} {ssh_s} ({rec['duration']}s)"
    if rec.get("error"):
        line += f"  !! {str(rec['error'])[:80]}"
    return line


# --------------------------------------------------------------------------- #
# dry-run
# --------------------------------------------------------------------------- #
def dry_run(targets: list, cfg, chash: str) -> int:
    print(f"[dry-run] batch_scan v{VERSION}  config_hash={chash}")
    print(f"[dry-run] targets={len(targets)}  concurrency={cfg.concurrency}  rate={cfg.rate}/s"
          f"  timeout={cfg.timeout}s  retries={cfg.retries}")
    print(f"[dry-run] ports={cfg.ports}")
    print(f"[dry-run] ssh_ports={sorted(cfg.ssh_ports)}  creds="
          + ", ".join(f"{i}){u}:***" for i, (u, _) in enumerate(cfg.creds, 1)))
    print("[dry-run] 不会执行 nmap / SSH，不写任何文件")
    print("")
    limit = cfg.stop_after or len(targets)
    for i, t in enumerate(targets[:limit], 1):
        print(f"[{i}/{len(targets)}] {t}")
        print("   nmap: " + " ".join(nmap_cmd(t, cfg)))
        print("   ssh : 端口 " + ",".join(str(p) for p in sorted(cfg.ssh_ports))
              + f"（nmap 判定开放 SSH 时）; {len(cfg.creds)} 次尝试: "
              + ", ".join(f"{i}){u}:***" for i, (u, _) in enumerate(cfg.creds, 1)))
    if cfg.stop_after and len(targets) > cfg.stop_after:
        print(f"... 其余 {len(targets) - cfg.stop_after} 个目标由 --stop-after 截断")
    est = len(targets[:limit]) / cfg.rate if cfg.rate > 0 else 0
    print(f"\n[dry-run] 计划处理 {min(len(targets), limit)} 个目标；"
          f"按 {cfg.rate}/s 限速预计 ≥{est:.0f}s（不含单目标扫描耗时）")
    return 0


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="批量 nmap -sV + SSH 弱口令扫描（并发/限速/退避/断点续扫）",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("--targets", default="targets.txt", help="目标文件（IP/hostname/CIDR，# 注释）")
    p.add_argument("--out", default=DEFAULT_OUT, help="输出目录")
    p.add_argument("--concurrency", type=int, default=8, help="并发目标数")
    p.add_argument("--rate", type=float, default=4.0, help="全局启动速率（目标/秒），0=不限")
    p.add_argument("--retries", type=int, default=3, help="nmap 失败重试次数（指数退避）")
    p.add_argument("--backoff-base", type=float, default=2.0, help="退避基数（秒）")
    p.add_argument("--backoff-cap", type=float, default=30.0, help="退避上限（秒）")
    p.add_argument("--timeout", type=int, default=180, help="单目标 nmap 超时（秒）")
    p.add_argument("--ports", default=DEFAULT_PORTS, help="nmap 端口子集")
    p.add_argument("--ssh-ports", default="22,2222", help="参与弱口令尝试的端口（nmap 判定开放时）")
    p.add_argument("--creds", default=DEFAULT_CREDS, help="弱口令列表 user:pass,user:pass,...")
    p.add_argument("--ssh-timeout", type=float, default=5.0, help="SSH 连接/认证超时（秒）")
    p.add_argument("--ssh-delay", type=float, default=0.5, help="同一目标两次尝试间延迟（秒）")
    p.add_argument("--no-ssh", action="store_true", help="只做 nmap，不做 SSH 弱口令")
    p.add_argument("--nmap-extra-args", default="", help="追加给 nmap 的参数（shlex 解析）")
    p.add_argument("--start-after", type=int, default=0, help="跳过前 N 个目标（辅助分段）")
    p.add_argument("--max-targets", type=int, default=0, help="最多处理 N 个目标（0=全部）")
    p.add_argument("--stop-after", type=int, default=0, help="处理 N 个目标后停止（kill switch）")
    p.add_argument("--dry-run", action="store_true", help="只打印计划，不执行、不落盘")
    p.add_argument("--reset", action="store_true", help="清空当前输出目录的断点与结果")
    p.add_argument("--force-resume", action="store_true", help="配置指纹不一致时仍续扫")
    p.add_argument("-v", "--verbose", action="store_true", help="调试日志")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.concurrency < 1:
        raise SystemExit("[!] --concurrency 必须 >= 1")
    if args.rate < 0 or args.retries < 1 or args.timeout < 1:
        raise SystemExit("[!] --rate >= 0, --retries >= 1, --timeout >= 1")

    cfg = Config()
    cfg.targets = args.targets
    cfg.out = Path(args.out)
    cfg.concurrency = args.concurrency
    cfg.rate = args.rate
    cfg.retries = args.retries
    cfg.backoff_base = args.backoff_base
    cfg.backoff_cap = args.backoff_cap
    cfg.timeout = args.timeout
    cfg.ports = args.ports
    cfg.ssh_ports = {int(x) for x in args.ssh_ports.split(",") if x.strip()}
    cfg.creds = parse_creds(args.creds)
    cfg.ssh_timeout = args.ssh_timeout
    cfg.ssh_delay = args.ssh_delay
    cfg.ssh_enabled = not args.no_ssh
    cfg.nmap_extra_args = shlex_split(args.nmap_extra_args)
    cfg.max_targets = args.max_targets
    cfg.stop_after = args.stop_after

    setup_logging(cfg.out, dry_run=args.dry_run)

    if not shutil.which("nmap"):
        raise SystemExit("[!] 找不到 nmap，请先安装（apt install nmap）")
    if not args.no_ssh and paramiko is None:
        log.warning("paramiko 未安装，SSH 弱口令阶段将跳过（pip install paramiko）")

    all_targets = parse_targets(Path(args.targets), args.max_targets)
    if args.start_after:
        all_targets = all_targets[args.start_after:]
    chash = config_hash(cfg)

    if args.dry_run:
        return dry_run(all_targets, cfg, chash)

    if args.reset:
        for name in ("results.jsonl", "state.json", "summary.json", "summary.md", "ssh_hits.txt"):
            f = cfg.out / name
            if f.exists():
                f.unlink()
                log.info("已删除 %s", f)

    store = Store(cfg.out, cfg, dry_run=False)
    store.load()
    store.check_resume(args.force_resume)

    remaining = [t for t in all_targets if t not in store.done]
    total = len(remaining)
    log.info("batch_scan v%s | 目标 %d（含已完成 %d）| 本次待扫 %d | 并发 %d | 限速 %.1f/s",
             VERSION, len(all_targets), len(store.done), total, cfg.concurrency, cfg.rate)
    log.info("端口: %s", cfg.ports)

    if total == 0:
        log.info("没有待扫目标（全部已完成）。可用 --reset 重新扫描。")
        store.write_summary({"interrupted": False, "elapsed": 0.0})
        return 0

    limiter = RateLimiter(cfg.rate)
    stop_event = threading.Event()
    interrupted = {"flag": False}

    def on_sigint(signum, frame):
        if interrupted["flag"]:
            eprint("\n[!] 再次收到中断，立即退出")
            os._exit(130)
        interrupted["flag"] = True
        stop_event.set()
        eprint("\n[!] 收到 SIGINT：不再提交新目标，等待进行中的任务收尾并保存进度…")

    signal.signal(signal.SIGINT, on_sigint)

    started = time.monotonic()
    claimed = 0
    claim_lock = threading.Lock()
    printed = 0
    print_lock = threading.Lock()

    def worker(target):
        nonlocal claimed
        if stop_event.is_set():
            return None
        with claim_lock:
            if cfg.stop_after and claimed >= cfg.stop_after:
                return None
            claimed += 1
        try:
            rec = process_target(target, cfg, store, limiter, stop_event)
        except Exception as e:  # noqa: BLE001 - 单目标异常不拖垮整批
            log.exception("%s 处理异常", target)
            rec = {"target": target, "ts": now_iso(), "status": "error",
                   "duration": 0, "open_ports": [], "ssh": {"attempted": 0, "hit": None},
                   "error": f"worker exception: {type(e).__name__}: {e}"}
        # 被中断且未获得命中信息的目标不落盘，保证下次运行会重新扫它
        aborted = rec.get("error") == "interrupted" or (
            stop_event.is_set() and not (rec.get("ssh") or {}).get("hit"))
        if not aborted:
            try:
                store.add(rec)
            except OSError as e:
                log.error("写入结果失败 %s: %s", target, e)
        nonlocal printed
        with print_lock:
            printed += 1
            suffix = "  [中断，未保存，可续扫]" if aborted else ""
            print(format_progress(printed, total, rec) + suffix, flush=True)
        return rec

    try:
        with cf.ThreadPoolExecutor(max_workers=cfg.concurrency) as ex:
            list(ex.map(worker, remaining))
    except KeyboardInterrupt:
        stop_event.set()
        interrupted["flag"] = True
        log.warning("主线程收到 KeyboardInterrupt，已保存的进度可续扫")

    elapsed = time.monotonic() - started
    summary = store.write_summary({"interrupted": interrupted["flag"], "elapsed": elapsed})
    c = summary["counts"] if summary else {}
    log.info("完成: 记录 %s | 成功 %s | 失败 %s | 有开放端口 %s | SSH 命中 %s | 耗时 %.1fs",
             c.get("records", 0), c.get("ok", 0), c.get("error", 0),
             c.get("with_open_ports", 0), c.get("ssh_hits", 0), elapsed)
    if interrupted["flag"]:
        log.info("已中断。再次运行相同命令即可从断点继续。")
        return 130
    return 0


def shlex_split(s: str) -> list:
    import shlex
    return shlex.split(s) if s else []


if __name__ == "__main__":
    sys.exit(main())
