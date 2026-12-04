"""Stage machine: RECON -> INITIAL_ACCESS -> PERSISTENCE -> LATERAL -> EXFIL."""

from __future__ import annotations

from .errors import BudgetExceeded, KillSwitchTripped, ModuleError
from .state import SATISFIED, STAGES

BRIEF_KEYS = {
    "RECON": ("open_ports", "source"),
    "INITIAL_ACCESS": ("username", "method"),
    "PERSISTENCE": ("task_name",),
    "LATERAL": ("username", "session_id"),
    "EXFIL": ("chunk_count", "chunk_size"),
}


class Orchestrator:
    def __init__(
        self,
        *,
        registry,
        state,
        ctx,
        log,
        guard,
        dry_run: bool = False,
        max_stage: str | None = None,
        stop_on_error: bool = True,
    ):
        self.registry = registry
        self.state = state
        self.ctx = ctx
        self.log = log
        self.guard = guard
        self.dry_run = dry_run
        self.max_stage = max_stage
        self.stop_on_error = stop_on_error

    def _order(self) -> list:
        if self.max_stage:
            return STAGES[: STAGES.index(self.max_stage) + 1]
        return list(STAGES)

    def run(self) -> dict:
        order = self._order()
        self.log.info(
            "ORCH",
            "kill chain starting",
            target=self.ctx.target,
            dry_run=self.dry_run,
            max_stage=self.max_stage or "EXFIL",
            state=str(self.state.path),
        )
        for stage in order:
            try:
                self.guard.check(f"before {stage}")
            except (KillSwitchTripped, BudgetExceeded) as exc:
                self._abort(stage, exc)
                raise

            current = self.state.status_of(stage)
            if current in SATISFIED:
                self.log.info(stage, f"skip (status={current})")
                continue

            module = self.registry[stage]
            self.state.begin(stage)
            attempt = self.state.stage(stage)["attempts"]
            self.log.info(stage, f"start module={module.name} attempt={attempt}")
            try:
                if self.dry_run:
                    result = module.plan(self.ctx)
                    self.state.finish(stage, "planned", result=result)
                    self.log.info(stage, "planned (dry-run, no side effects)")
                else:
                    result = module.run(self.ctx)
                    if not isinstance(result, dict):
                        raise ModuleError(f"{stage}: module returned {type(result).__name__}, expected dict")
                    self.state.set_context(stage.lower(), result)
                    self.state.finish(stage, "done", result=result)
                    self.log.info(stage, "stage done", **self._brief(stage, result))
            except (KillSwitchTripped, BudgetExceeded) as exc:
                self.state.finish(stage, "aborted", error=str(exc))
                self._abort(stage, exc)
                raise
            except Exception as exc:
                self.state.finish(stage, "failed", error=f"{type(exc).__name__}: {exc}")
                self.state.set_status("failed")
                self.log.error(stage, f"stage failed: {type(exc).__name__}: {exc}")
                if self.stop_on_error:
                    raise
                self.log.warn(stage, "continue_on_error enabled; moving to next stage")

        self._finalize()
        self.log.info("ORCH", "kill chain finished", status=self.state.data["status"])
        return self.state.data

    def _brief(self, stage: str, result: dict) -> dict:
        return {k: result[k] for k in BRIEF_KEYS.get(stage, ()) if k in result}

    def _abort(self, stage: str, exc: Exception) -> None:
        self.state.data["status"] = "aborted"
        self.state.data["abort_reason"] = f"{type(exc).__name__}: {exc}"
        self.state.data["abort_stage"] = stage
        self.state.save()
        self.log.error(stage, f"chain aborted: {exc}")

    def _finalize(self) -> None:
        statuses = [self.state.status_of(s) for s in STAGES]
        if "failed" in statuses:
            final = "failed"
        elif all(s in SATISFIED for s in statuses):
            final = "completed"
        else:
            final = "paused"
        self.state.data["status"] = final
        self.state.data["max_stage"] = self.max_stage
        self.state.save()
