"""Test-device controller firmware (host-runnable reference + mock IO)."""

from .config import DeadmanAction, DeviceConfig, GroundConfig, Operator
from .controller import DeviceController, GroundStation, SimHarness
from .mock_io import FakeClock, FakeRadio, SimEnv, UartMock
from .state_machine import (
    TRANSITION_TABLE,
    ArmingStateMachine,
    Event,
    State,
    Transition,
)
from .telemetry import TelemetrySample, decode_frame, encode_frame

__all__ = [
    "DeadmanAction", "DeviceConfig", "GroundConfig", "Operator",
    "DeviceController", "GroundStation", "SimHarness",
    "FakeClock", "FakeRadio", "SimEnv", "UartMock",
    "TRANSITION_TABLE", "ArmingStateMachine", "Event", "State", "Transition",
    "TelemetrySample", "decode_frame", "encode_frame",
]

__version__ = "1.0.0"
