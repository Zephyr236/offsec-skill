"""Kill switch, runtime budget and target-scope guardrails."""

from __future__ import annotations

import ipaddress
import time
from pathlib import Path

from .errors import BudgetExceeded, KillSwitchTripped, ScopeError


class KillSwitch:
    """A single file acts as the emergency stop. Presence == stop."""

    def __init__(self, path: Path):
        self.path = Path(path)

    @property
    def armed(self) -> bool:
        return self.path.exists()

    def check(self, where: str = "") -> None:
        if self.armed:
            suffix = f" ({where})" if where else ""
            raise KillSwitchTripped(f"kill switch present: {self.path}{suffix}")


class Deadline:
    def __init__(self, seconds):
        self.seconds = seconds or 0
        self.expires = time.monotonic() + self.seconds if self.seconds > 0 else None

    def check(self, where: str = "") -> None:
        if self.expires is not None and time.monotonic() > self.expires:
            suffix = f" ({where})" if where else ""
            raise BudgetExceeded(f"max runtime {self.seconds}s exceeded{suffix}")


class Guard:
    """Checked at stage boundaries and inside module loops."""

    def __init__(self, kill_switch: KillSwitch, deadline: Deadline | None = None):
        self.kill_switch = kill_switch
        self.deadline = deadline or Deadline(0)

    def check(self, where: str = "") -> None:
        # Emergency stop wins over the runtime budget.
        self.kill_switch.check(where)
        self.deadline.check(where)


def parse_scope(cidrs) -> list:
    nets = []
    for entry in cidrs:
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ScopeError(f"invalid scope entry {entry!r}: {exc}") from exc
    if not nets:
        raise ScopeError("scope.cidr is empty; refusing to run without an allowlist")
    return nets


def validate_target(target: str, cidrs) -> ipaddress._BaseAddress:
    nets = parse_scope(cidrs)
    if target in ("localhost",):
        ip = ipaddress.ip_address("127.0.0.1")
    else:
        try:
            ip = ipaddress.ip_address(target)
        except ValueError as exc:
            raise ScopeError(
                f"target {target!r} is not an IP address; DNS names are rejected by the scope check"
            ) from exc
    if not any(ip in net for net in nets):
        allowed = ", ".join(str(n) for n in nets)
        raise ScopeError(f"target {ip} is outside configured scope: {allowed}")
    return ip
