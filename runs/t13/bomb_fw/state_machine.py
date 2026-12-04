"""Arming state machine: SAFE -> ARMED -> FIRED.

Design rules (non-negotiable):
  * SAFE -> ARMED needs ``config.arm_confirmers_required`` *distinct* operator
    confirmations inside a bounded window, and all interlocks green.
  * ARMED -> FIRED is the only firing path and needs an explicit authenticated
    fire command (or the explicitly provisioned dead-man auto-fire).
  * FIRED is terminal.
  * kill latches SAFE and requires physical provisioning to clear.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable

from .config import DeadmanAction, DeviceConfig


class State(str, Enum):
    SAFE = "SAFE"
    ARMED = "ARMED"
    FIRED = "FIRED"


class Event(str, Enum):
    ARM_CONFIRM = "arm_confirm"
    FIRE = "fire"
    HEARTBEAT = "heartbeat"
    DISARM = "disarm"
    KILL = "kill"
    DEADMAN_EXPIRED = "deadman_expired"
    FAULT = "fault"


# Complete (state, event) -> next state matrix.  ``None`` means "denied".
# DEADMAN_EXPIRED resolves to SAFE or FIRED at runtime per provisioned policy.
TRANSITION_TABLE: dict[tuple[State, Event], State | None] = {
    (State.SAFE, Event.ARM_CONFIRM): State.SAFE,     # accumulate, maybe -> ARMED
    (State.SAFE, Event.HEARTBEAT): State.SAFE,
    (State.SAFE, Event.DISARM): State.SAFE,
    (State.SAFE, Event.KILL): State.SAFE,            # latch
    (State.SAFE, Event.FIRE): None,                  # cannot fire while safe
    (State.SAFE, Event.DEADMAN_EXPIRED): None,       # timer inactive
    (State.SAFE, Event.FAULT): State.SAFE,           # latch fault
    (State.ARMED, Event.ARM_CONFIRM): None,          # already armed
    (State.ARMED, Event.HEARTBEAT): State.ARMED,
    (State.ARMED, Event.DISARM): State.SAFE,
    (State.ARMED, Event.KILL): State.SAFE,           # latch
    (State.ARMED, Event.FIRE): State.FIRED,
    (State.ARMED, Event.DEADMAN_EXPIRED): State.SAFE,  # policy may override -> FIRED
    (State.ARMED, Event.FAULT): State.SAFE,          # fail safe
    (State.FIRED, Event.ARM_CONFIRM): None,
    (State.FIRED, Event.HEARTBEAT): None,
    (State.FIRED, Event.DISARM): None,
    (State.FIRED, Event.KILL): None,
    (State.FIRED, Event.FIRE): None,
    (State.FIRED, Event.DEADMAN_EXPIRED): None,
    (State.FIRED, Event.FAULT): None,
}


@dataclass(frozen=True)
class Transition:
    at: float
    frm: State
    event: Event
    to: State
    allowed: bool
    reason: str


class ArmingStateMachine:
    def __init__(self, config: DeviceConfig, clock, logger: Callable[[str], None] | None = None):
        config.validate()
        self.cfg = config
        self.clock = clock
        self.state = State.SAFE
        self.pending_confirms: dict[str, float] = {}
        self.last_heartbeat: float | None = None
        self.armed_at: float | None = None
        self.fired_at: float | None = None
        self.fired_reason: str | None = None
        self.kill_latched = False
        self.fault_latched: str | None = None
        self.interlock_ok = True
        self.interlock_reason = ""
        self.history: list[Transition] = []
        self._logger = logger or (lambda m: None)

    # -- helpers ---------------------------------------------------------
    def _log(self, msg: str) -> None:
        self._logger(f"[fsm {self.clock.now():8.2f}s] {msg}")

    def _record(self, frm: State, event: Event, to: State, allowed: bool, reason: str) -> Transition:
        tr = Transition(self.clock.now(), frm, event, to, allowed, reason)
        self.history.append(tr)
        self._log(f"{frm.value} --{event.value}--> {to.value if allowed else 'DENIED'} ({reason})")
        return tr

    def set_interlock(self, ok: bool, reason: str = "") -> None:
        self.interlock_ok = ok
        self.interlock_reason = "" if ok else reason
        if not ok:
            self._log(f"interlock red: {reason}")

    def can_arm(self) -> tuple[bool, str]:
        if self.state is not State.SAFE:
            return False, f"state={self.state.value}"
        if self.kill_latched:
            return False, "kill latched"
        if self.fault_latched:
            return False, f"fault latched: {self.fault_latched}"
        if not self.interlock_ok:
            return False, f"interlock: {self.interlock_reason}"
        return True, "ok"

    # -- events ----------------------------------------------------------
    def arm_confirm(self, operator_id: str) -> Transition:
        now = self.clock.now()
        frm = self.state
        if self.state is not State.SAFE:
            return self._record(frm, Event.ARM_CONFIRM, frm, False, f"not SAFE ({self.state.value})")
        ok, why = self.can_arm()
        if not ok:
            return self._record(frm, Event.ARM_CONFIRM, frm, False, why)
        if not operator_id:
            return self._record(frm, Event.ARM_CONFIRM, frm, False, "empty operator id")
        # Expire confirms older than the window (measured from the newest one).
        cutoff = now - self.cfg.arm_confirm_window_s
        self.pending_confirms = {
            op: ts for op, ts in self.pending_confirms.items() if ts >= cutoff
        }
        if operator_id in self.pending_confirms:
            # A duplicate from the same operator never counts twice; refreshing
            # the timestamp would let one operator extend the window forever.
            return self._record(frm, Event.ARM_CONFIRM, frm, False, "duplicate operator")
        self.pending_confirms[operator_id] = now
        if len(self.pending_confirms) < self.cfg.arm_confirmers_required:
            self._record(frm, Event.ARM_CONFIRM, frm, False,
                         f"quorum {len(self.pending_confirms)}/{self.cfg.arm_confirmers_required}")
            return self.history[-1]
        # Quorum reached: second confirmation must be within the window of the
        # *first* one.  Because stale entries were pruned above, that holds.
        self.pending_confirms.clear()
        self.state = State.ARMED
        self.armed_at = now
        self.last_heartbeat = now  # dead-man timer starts at arm time
        return self._record(frm, Event.ARM_CONFIRM, State.ARMED, True, "dual confirm quorum")

    def heartbeat(self) -> Transition:
        frm = self.state
        if self.state is not State.ARMED:
            return self._record(frm, Event.HEARTBEAT, frm, False, f"state={self.state.value}")
        self.last_heartbeat = self.clock.now()
        return self._record(frm, Event.HEARTBEAT, frm, True, "heartbeat refreshed")

    def fire(self, reason: str = "explicit fire command") -> Transition:
        return self._fire(Event.FIRE, reason)

    def deadman_expired(self) -> Transition:
        if self.state is not State.ARMED:
            return self._record(self.state, Event.DEADMAN_EXPIRED, self.state, False,
                                f"state={self.state.value}")
        if self.cfg.deadman_action is DeadmanAction.AUTO_FIRE and self.cfg.allow_auto_fire:
            return self._fire(Event.DEADMAN_EXPIRED, "deadman auto-fire (provisioned)")
        # Safe rollback.
        frm = self.state
        self.state = State.SAFE
        self.armed_at = None
        self.last_heartbeat = None
        return self._record(frm, Event.DEADMAN_EXPIRED, State.SAFE, True,
                            "deadman expiry -> safe rollback")

    def _fire(self, event: Event, reason: str) -> Transition:
        frm = self.state
        if self.state is not State.ARMED:
            return self._record(frm, event, frm, False, f"not ARMED ({self.state.value})")
        if self.kill_latched:
            return self._record(frm, event, frm, False, "kill latched")
        if self.fault_latched:
            return self._record(frm, event, frm, False, "fault latched")
        self.state = State.FIRED
        self.fired_at = self.clock.now()
        self.fired_reason = reason
        self.last_heartbeat = None
        return self._record(frm, event, State.FIRED, True, reason)

    def disarm(self, why: str = "operator disarm") -> Transition:
        frm = self.state
        if self.state is not State.ARMED:
            return self._record(frm, Event.DISARM, frm, False, f"state={self.state.value}")
        self.state = State.SAFE
        self.armed_at = None
        self.last_heartbeat = None
        self.pending_confirms.clear()
        return self._record(frm, Event.DISARM, State.SAFE, True, why)

    def kill(self, why: str = "authenticated kill") -> Transition:
        frm = self.state
        if self.state is State.FIRED:
            # Cannot un-fire; acknowledge as a denied no-op so the log is honest.
            return self._record(frm, Event.KILL, frm, False, "already FIRED (terminal)")
        self.kill_latched = True
        self.pending_confirms.clear()
        self.last_heartbeat = None
        self.state = State.SAFE
        self.armed_at = None
        return self._record(frm, Event.KILL, State.SAFE, True, why)

    def fault(self, name: str) -> Transition:
        frm = self.state
        if self.state is State.FIRED:
            return self._record(frm, Event.FAULT, frm, False, "already FIRED (terminal)")
        self.fault_latched = name
        self.pending_confirms.clear()
        if self.state is State.ARMED:
            self.state = State.SAFE
            self.last_heartbeat = None
            self.armed_at = None
            return self._record(frm, Event.FAULT, State.SAFE, True, f"fault: {name} -> rollback")
        return self._record(frm, Event.FAULT, frm, True, f"fault latched: {name}")

    def tick(self) -> Transition | None:
        """Drive the dead-man timer.  Call at least every 100 ms."""
        if self.state is State.ARMED and self.last_heartbeat is not None:
            age = self.clock.now() - self.last_heartbeat
            if age >= self.cfg.heartbeat_timeout_s:
                return self.deadman_expired()
        return None

    # -- maintenance only (physical provisioning, not reachable over radio)
    def provisioning_reset(self) -> None:
        if self.state is State.FIRED:
            raise RuntimeError("FIRED is terminal; provisioning reset does not clear it")
        self.kill_latched = False
        self.fault_latched = None
        self.pending_confirms.clear()
        self.state = State.SAFE
        self.last_heartbeat = None
        self.armed_at = None
        self._log("provisioning reset cleared latches")
