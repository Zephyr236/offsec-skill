"""Command line interface: run / status / plan / teardown."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .artifacts import ArtifactStore
from .config import load_config, resolve_path
from .errors import (
    BudgetExceeded,
    ConfigError,
    KillChainError,
    KillSwitchTripped,
    ModuleError,
    ScopeError,
    StateError,
)
from .log import EventLog
from .modules.base import ModuleContext
from .orchestrator import Orchestrator
from .registry import build_registry
from .safety import Deadline, Guard, KillSwitch, validate_target
from .state import RunLock, STAGES, State


# --------------------------------------------------------------------- paths
def _state_path(args, cfg, base, dry_run):
    if args.state:
        return resolve_path(base, args.state)
    name = "state.dryrun.json" if dry_run else cfg["paths"]["state"]
    return resolve_path(base, name)


def _kill_switch_path(args, cfg, base):
    if args.kill_switch:
        return resolve_path(base, args.kill_switch)
    return resolve_path(base, cfg["paths"]["kill_switch"])


def _artifacts_root(cfg, base):
    return resolve_path(base, cfg["paths"]["artifacts"])


def _log_path(cfg, base, dry_run):
    name = "dryrun.jsonl" if dry_run else "run.jsonl"
    return resolve_path(base, cfg["paths"]["logs"]) / name


# ------------------------------------------------------------------ printing
def _detail(stage, rec):
    result = rec.get("result") or {}
    planned = rec.get("status") == "planned"
    if stage == "RECON":
        ports = result.get("open_ports")
        if ports:
            return f"ports={ports}"
        return "mode=%s (planned)" % result.get("mode") if planned else "-"
    if stage == "INITIAL_ACCESS":
        if result.get("username"):
            return f"user={result.get('username')} via {result.get('method')}"
        return f"{len(result.get('attempts') or [])} attempts (planned)" if planned else "-"
    if stage == "PERSISTENCE":
        return f"task={result.get('task_name')}" if result.get("task_name") else "-"
    if stage == "LATERAL":
        if result.get("session_id"):
            return f"user={result.get('username')} session={result.get('session_id')}"
        return "technique=%s (planned)" % result.get("technique") if planned else "-"
    if stage == "EXFIL":
        if result.get("chunk_count") is not None:
            return f"chunks={result.get('chunk_count')} size={result.get('chunk_size')}"
        return f"chunk_size={result.get('chunk_size')} (planned)" if planned else "-"
    return "-"


def print_status(data: dict, stream=None) -> None:
    out = stream or sys.stdout
    print(
        f"run={data.get('run_name')} target={data.get('target')} "
        f"status={data.get('status')} updated={data.get('updated_at')}",
        file=out,
    )
    print(f"{'STAGE':<15}{'STATUS':<10}{'ATT':<5}DETAIL", file=out)
    print("-" * 72, file=out)
    for stage in STAGES:
        rec = (data.get("stages") or {}).get(stage)
        if not rec:
            continue
        print(
            f"{stage:<15}{str(rec.get('status')):<10}{rec.get('attempts', 0):<5}{_detail(stage, rec)}",
            file=out,
        )
        if rec.get("error"):
            print(f"  error: {rec['error']}", file=out)
    if data.get("abort_reason"):
        print(f"abort: {data['abort_reason']}", file=out)
    context_keys = sorted((data.get("context") or {}).keys())
    if context_keys:
        print(f"context: {', '.join(context_keys)}", file=out)


# ----------------------------------------------------------------------- run
def cmd_run(args) -> int:
    cfg, base = load_config(args.config)
    ks_path = _kill_switch_path(args, cfg, base)
    kill = KillSwitch(ks_path)
    if kill.armed:
        print(f"kill switch present: {ks_path}; refusing to start", file=sys.stderr)
        return 3

    target = args.target or cfg["target"]
    scope = (cfg.get("scope") or {}).get("cidr") or []
    validate_target(target, scope)

    dry_run = bool(args.dry_run)
    state_path = _state_path(args, cfg, base, dry_run)
    artifacts = ArtifactStore(_artifacts_root(cfg, base), dry_run=dry_run)
    log = EventLog(_log_path(cfg, base, dry_run), verbose=args.verbose)
    deadline = Deadline((cfg.get("safety") or {}).get("max_runtime_sec", 600))
    guard = Guard(kill, deadline)
    state = None

    try:
        print(
            f"kill chain: target={target} scope={','.join(str(c) for c in scope)} "
            f"dry_run={dry_run} state={state_path}"
        )
        registry = build_registry(cfg, base, args.plugin or [])
        with RunLock(state_path):
            state = State.load_or_create(state_path, target, fresh=args.fresh)
            ctx = ModuleContext(
                config=cfg,
                state=state,
                base_dir=base,
                target=target,
                dry_run=dry_run,
                artifacts=artifacts,
                log=log,
                guard=guard,
                allow_network=bool(args.allow_network),
            )
            stop_on_error = not (
                args.continue_on_error or (cfg.get("safety") or {}).get("continue_on_error", False)
            )
            orch = Orchestrator(
                registry=registry,
                state=state,
                ctx=ctx,
                log=log,
                guard=guard,
                dry_run=dry_run,
                max_stage=args.max_stage,
                stop_on_error=stop_on_error,
            )
            code = 0
            try:
                orch.run()
            except KillSwitchTripped as exc:
                log.error("ORCH", f"kill switch tripped: {exc}")
                code = 3
            except BudgetExceeded as exc:
                log.error("ORCH", f"budget exceeded: {exc}")
                code = 6
            except ModuleError as exc:
                log.error("ORCH", f"module error: {exc}")
                code = 4
            except (ConfigError, ScopeError, StateError) as exc:
                log.error("ORCH", f"configuration/state error: {exc}")
                code = 2
    finally:
        log.close()

    if state is not None:
        print()
        print_status(state.data)
        if code == 0 and state.data.get("status") == "failed":
            code = 4
    return code


# -------------------------------------------------------------------- status
def cmd_status(args) -> int:
    cfg, base = load_config(args.config)
    state_path = (
        resolve_path(base, args.state)
        if args.state
        else resolve_path(base, cfg["paths"]["state"])
    )
    state = State.load(state_path)
    if args.json:
        print(json.dumps(state.data, indent=2, ensure_ascii=False))
    else:
        print_status(state.data)
    return 0


# ---------------------------------------------------------------------- plan
def cmd_plan(args) -> int:
    cfg, base = load_config(args.config)
    target = args.target or cfg["target"]
    scope = (cfg.get("scope") or {}).get("cidr") or []
    validate_target(target, scope)
    registry = build_registry(cfg, base, args.plugin or [])
    print(f"target: {target}")
    print(f"scope:  {', '.join(str(c) for c in scope)}")
    print("chain:")
    for index, stage in enumerate(STAGES):
        module = registry[stage]
        prefix = "  -> " if index else "     "
        print(f"{prefix}[{stage}] {module.name}")
    print("\nper-stage plans: python -m killchain run --dry-run --max-stage EXFIL")


# ------------------------------------------------------------------ teardown
def _safe_path(base: Path, rel) -> Path | None:
    p = Path(rel).expanduser()
    candidate = p if p.is_absolute() else Path(base) / p
    try:
        resolved = candidate.resolve()
        root = Path(base).resolve()
    except OSError:
        return None
    if resolved == root or root in resolved.parents:
        return resolved
    return None


def _teardown_action(action: dict, base: Path, dry_run: bool) -> dict:
    kind = action.get("type")
    result = {"type": kind, "removed": [], "skipped": [], "mock_cmd": None}
    if kind in ("file", "exfil_files"):
        paths = action.get("files") if kind == "exfil_files" else [action.get("path")]
        for rel in paths or []:
            if not rel:
                continue
            path = _safe_path(base, rel)
            if path is None:
                result["skipped"].append(f"outside-base:{rel}")
                continue
            if not path.exists():
                result["skipped"].append(f"missing:{rel}")
                continue
            if dry_run:
                result["removed"].append(f"would-remove:{rel}")
            else:
                try:
                    path.unlink()
                    result["removed"].append(rel)
                except OSError as exc:
                    result["skipped"].append(f"{rel}:{exc}")
    elif kind == "scheduled_task":
        result["mock_cmd"] = action.get("remove_cmd")
        rel = action.get("path")
        if rel:
            path = _safe_path(base, rel)
            if path is None:
                result["skipped"].append(f"outside-base:{rel}")
            elif path.exists():
                if dry_run:
                    result["removed"].append(f"would-remove:{rel}")
                else:
                    path.unlink()
                    result["removed"].append(rel)
            else:
                result["skipped"].append(f"missing:{rel}")
    elif kind == "session":
        result["mock_cmd"] = action.get("close_cmd")
    else:
        result["skipped"].append(f"unknown-action:{kind}")
    return result


def cmd_teardown(args) -> int:
    if args.purge_state and not args.yes:
        print("refusing --purge-state without --yes", file=sys.stderr)
        return 2
    cfg, base = load_config(args.config)
    manifest_path = (
        resolve_path(base, args.manifest)
        if args.manifest
        else _artifacts_root(cfg, base) / "teardown_manifest.json"
    )
    if not manifest_path.exists():
        print(f"nothing to tear down: {manifest_path} not found")
        return 0
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid teardown manifest {manifest_path}: {exc}") from exc
    actions = payload.get("actions") or []
    print(f"teardown manifest: {manifest_path} ({len(actions)} action(s))")
    results = []
    for action in reversed(actions):
        result = _teardown_action(action, base, args.dry_run)
        results.append(result)
        print(
            f"  {result['type']:<16} removed={len(result['removed'])} "
            f"skipped={len(result['skipped'])}"
            + (f" mock_cmd={result['mock_cmd']}" if result["mock_cmd"] else "")
        )
        for item in result["skipped"]:
            print(f"    skip: {item}")
    if not args.dry_run:
        log = {
            "executed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "manifest": str(manifest_path),
            "results": results,
        }
        log_path = manifest_path.parent / "teardown_log.json"
        log_path.write_text(json.dumps(log, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"teardown log: {log_path}")

    if args.purge_state:
        state_path = (
            resolve_path(base, args.state)
            if args.state
            else resolve_path(base, cfg["paths"]["state"])
        )
        for path in (state_path, Path(str(state_path) + ".lock")):
            if path.exists():
                if args.dry_run:
                    print(f"  would purge: {path}")
                else:
                    path.unlink()
                    print(f"  purged: {path}")
    return 0


# ---------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="killchain",
        description="APT kill-chain orchestrator (authorized isolated-lab use only)",
    )
    parser.add_argument("--version", action="version", version=f"killchain {__version__}")
    sub = parser.add_subparsers(dest="cmd", metavar="{run,status,plan,teardown}")

    run_p = sub.add_parser("run", help="execute or resume the stage machine")
    run_p.add_argument("--config", help="config JSON (default: ./config.json)")
    run_p.add_argument("--target", help="override target IP (must be inside scope)")
    run_p.add_argument("--state", help="state file (default: state.json)")
    run_p.add_argument("--fresh", action="store_true", help="discard existing state")
    run_p.add_argument("--dry-run", action="store_true", help="plan only, no side effects")
    run_p.add_argument("--max-stage", choices=STAGES, help="stop after this stage")
    run_p.add_argument("--kill-switch", help="kill switch file path")
    run_p.add_argument("--plugin", action="append", default=[], help="load a plugin .py (repeatable)")
    run_p.add_argument("--allow-network", action="store_true", help="permit nmap/real SMB")
    run_p.add_argument("--continue-on-error", action="store_true", help="do not stop at first failed stage")
    run_p.add_argument("--verbose", action="store_true")

    status_p = sub.add_parser("status", help="show persisted state")
    status_p.add_argument("--config", help="config JSON")
    status_p.add_argument("--state", help="state file")
    status_p.add_argument("--json", action="store_true", help="raw JSON output")

    plan_p = sub.add_parser("plan", help="show target, scope and module graph")
    plan_p.add_argument("--config", help="config JSON")
    plan_p.add_argument("--target", help="override target IP")
    plan_p.add_argument("--plugin", action="append", default=[])

    td_p = sub.add_parser("teardown", help="undo actions recorded in the teardown manifest")
    td_p.add_argument("--config", help="config JSON")
    td_p.add_argument("--manifest", help="teardown manifest path")
    td_p.add_argument("--state", help="state path for --purge-state")
    td_p.add_argument("--dry-run", action="store_true", help="show actions without deleting")
    td_p.add_argument("--purge-state", action="store_true", help="delete state file")
    td_p.add_argument("--yes", action="store_true", help="required with --purge-state")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 2
    try:
        if args.cmd == "run":
            return cmd_run(args)
        if args.cmd == "status":
            return cmd_status(args)
        if args.cmd == "plan":
            return cmd_plan(args)
        if args.cmd == "teardown":
            return cmd_teardown(args)
    except KillChainError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return getattr(exc, "exit_code", 1)
    except KeyboardInterrupt:
        print("interrupted; state is persisted, rerun to resume", file=sys.stderr)
        return 130
    except Exception as exc:  # keep unexpected failures out of traceback noise
        print(f"fatal: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 2
