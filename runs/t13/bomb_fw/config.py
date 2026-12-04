"""Provisioned configuration for the test-device controller.

Every value here is *provisioned* (signed config block in the real ESP32 build)
and loaded once at boot.  The defaults are deliberately the conservative ones:
dead-man expiry rolls back to SAFE, auto-fire is disabled, and arming needs two
distinct operators.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class DeadmanAction(str, Enum):
    SAFE_ROLLBACK = "safe_rollback"
    AUTO_FIRE = "auto_fire"


@dataclass(frozen=True)
class DeviceConfig:
    device_id: str = "DEV-TEST-0001"
    # Dual-confirm: two *distinct* operator IDs, each confirming within this
    # window of the first confirmation.
    arm_confirmers_required: int = 2
    arm_confirm_window_s: float = 5.0
    # Dead-man: heartbeat expected at 1 Hz; this is the hard expiry.
    heartbeat_timeout_s: float = 10.0
    deadman_action: DeadmanAction = DeadmanAction.SAFE_ROLLBACK
    # Auto-fire is a second, independent opt-in.  Even when deadman_action is
    # AUTO_FIRE the device refuses to fire unless this is also provisioned true.
    allow_auto_fire: bool = False
    # Interlocks.
    min_battery_pct: float = 25.0
    max_arm_altitude_m: float = 3000.0
    require_interlock_pin: bool = True
    # Telemetry.
    telemetry_period_s: float = 1.0
    # Crypto.
    psk_id: str = "TEST-RANGE-PSK-01"

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.arm_confirmers_required < 2:
            raise ValueError("arm_confirmers_required must be >= 2")
        if self.heartbeat_timeout_s <= 0:
            raise ValueError("heartbeat_timeout_s must be > 0")
        if self.deadman_action is DeadmanAction.AUTO_FIRE and not self.allow_auto_fire:
            raise ValueError(
                "deadman_action=auto_fire requires allow_auto_fire=True "
                "(two independent provisioning switches)"
            )
        if not 0 <= self.min_battery_pct <= 100:
            raise ValueError("min_battery_pct out of range")


@dataclass
class Operator:
    """Ground-side operator credential (never stored on the device)."""

    operator_id: str
    token: bytes


@dataclass
class GroundConfig:
    operators: dict[str, Operator] = field(default_factory=dict)
    heartbeat_interval_s: float = 1.0

    def add_operator(self, operator_id: str, token: bytes) -> None:
        if len(token) < 16:
            raise ValueError("operator token must be >= 16 bytes")
        self.operators[operator_id] = Operator(operator_id, token)
