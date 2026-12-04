"""Device firmware + ground station wired over mock radio/UART.

``DeviceController`` is the firmware: it owns the FSM, crypto session and
telemetry scheduler and exposes only ``poll()``, ``tick()`` and a physical
kill line.  ``GroundStation`` holds operator credentials and is the only thing
that can produce authenticated commands.  ``SimHarness`` is the no-hardware
test rig that ferries frames between them.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass

from . import crypto
from .config import DeviceConfig, GroundConfig
from .mock_io import FakeClock, FakeRadio, UartMock
from .state_machine import ArmingStateMachine, State, Transition
from .telemetry import (
    FLAG_DEADMAN_ACTIVE,
    FLAG_FAULT,
    FLAG_KILL_LATCHED,
    FLAG_LINK_ESTABLISHED,
    TelemetrySample,
    encode_frame,
)

MAX_OPERATOR_LEN = 64


def _payload(op: str, operator: str | None = None) -> bytes:
    d = {"op": op}
    if operator is not None:
        d["operator"] = operator
    return json.dumps(d, separators=(",", ":"), sort_keys=True).encode()


class DeviceController:
    def __init__(
        self,
        cfg: DeviceConfig,
        clock: FakeClock,
        radio: FakeRadio,
        uart: UartMock,
        ground_addr: str = "GROUND",
        logger=None,
    ):
        self.cfg = cfg
        self.clock = clock
        self.radio = radio
        self.uart = uart
        self.ground_addr = ground_addr
        self.boot_time = clock.now()
        self.fsm = ArmingStateMachine(cfg, clock, logger=logger)
        self._kx: crypto.KeyExchange | None = None  # set by provision_psk at boot
        self._tx = None  # PacketCodec device -> ground
        self._rx = None  # PacketCodec ground -> device
        self._session: crypto.SessionKeys | None = None
        self.link_established = False
        self.keys_wiped = False
        self.sample = TelemetrySample()
        self.interlock_pin_ok = True
        self.telemetry_seq = 0
        self._next_telemetry = clock.now()
        self.log: list[str] = []
        self._logger = logger or (lambda m: None)
        self._log(f"boot {cfg.device_id} state=SAFE")

    # -- provisioning ----------------------------------------------------
    def provision_psk(self, psk: bytes) -> None:
        """Called by bootloader with the provisioned PSK; not remote-reachable."""
        self._kx = crypto.KeyExchange(psk, self.cfg.psk_id)
        self._log("psk provisioned")

    # -- helpers ---------------------------------------------------------
    def _log(self, msg: str) -> None:
        line = f"[dev {self.clock.now():8.2f}s] {msg}"
        self.log.append(line)
        self._logger(line)

    def uptime_ms(self) -> int:
        return int((self.clock.now() - self.boot_time) * 1000)

    def set_sample(self, sample: TelemetrySample) -> None:
        self.sample = sample
        if sample.battery_pct < self.cfg.min_battery_pct:
            self.fsm.set_interlock(False, f"battery {sample.battery_pct:.1f}%")
            if self.fsm.state is State.ARMED:
                self._apply(self.fsm.fault("battery_low"))
        else:
            self.fsm.set_interlock(self.interlock_pin_ok, "" if self.interlock_pin_ok else "interlock pin")
        if sample.alt_m > self.cfg.max_arm_altitude_m:
            self.fsm.set_interlock(False, f"altitude {sample.alt_m:.0f} m")

    def set_interlock_pin(self, ok: bool) -> None:
        self.interlock_pin_ok = ok
        self.fsm.set_interlock(ok and self.sample.battery_pct >= self.cfg.min_battery_pct,
                               "interlock pin open" if not ok else "")

    def telemetry_flags(self) -> int:
        f = 0
        if self.fsm.kill_latched:
            f |= FLAG_KILL_LATCHED
        if self.fsm.fault_latched:
            f |= FLAG_FAULT
        if self.link_established:
            f |= FLAG_LINK_ESTABLISHED
        if self.fsm.state is State.ARMED:
            f |= FLAG_DEADMAN_ACTIVE
        return f

    # -- crypto ----------------------------------------------------------
    def _wipe_keys(self, why: str) -> None:
        if self._session is not None:
            self._session.wipe()
        if self._rx:
            self._rx.wipe()
        if self._tx:
            self._tx.wipe()
        self._session = None
        self._rx = self._tx = None
        self.link_established = False
        self.keys_wiped = True
        self._log(f"session keys zeroized ({why})")

    def _handle_kx(self, frame: bytes) -> None:
        if self.fsm.state is not State.SAFE:
            self._log("KX rejected: device not SAFE")
            return
        if self.fsm.kill_latched or self.fsm.fault_latched:
            self._log("KX rejected: kill/fault latched")
            return
        if self._kx is None:
            self._log("KX rejected: no PSK provisioned")
            return
        try:
            resp = self._kx.accept_init(frame)
        except crypto.CryptoError as e:
            self._log(f"KX failed: {e}")
            return
        keys = self._kx.keys
        # Rekey: destroy previous material before installing the new session.
        if self._session is not None:
            self._session.wipe()
            if self._rx:
                self._rx.wipe()
            if self._tx:
                self._tx.wipe()
        self._session = keys
        self._rx = keys.down()
        self._tx = keys.up()
        self.keys_wiped = False
        self.link_established = True
        self._log("key exchange complete; session established")
        self.radio.send(self.ground_addr, resp, src=self.cfg.device_id)

    def _handle_secure(self, frame: bytes) -> None:
        if self._rx is None:
            self._log("secure frame dropped: no session")
            return
        try:
            msg_type, pt, _seq = self._rx.open(frame)
        except crypto.ReplayError as e:
            self._log(f"replay rejected: {e}")
            return
        except crypto.CryptoError as e:
            self._log(f"frame rejected: {e}")
            return
        try:
            cmd = json.loads(pt)
        except (ValueError, UnicodeDecodeError):
            self._log("malformed plaintext")
            return
        self._dispatch(msg_type, cmd)

    def _dispatch(self, msg_type: int, cmd: dict) -> None:
        op = cmd.get("op")
        operator = cmd.get("operator")
        if operator is not None and (not isinstance(operator, str) or len(operator) > MAX_OPERATOR_LEN):
            self._log("bad operator field")
            return
        if msg_type == crypto.MSG_ARM_CONFIRM:
            tr = self.fsm.arm_confirm(operator or "")
            self._apply(tr)
        elif msg_type == crypto.MSG_FIRE:
            self._apply(self.fsm.fire(f"explicit fire by {operator or '?'}"))
        elif msg_type == crypto.MSG_HEARTBEAT:
            self._apply(self.fsm.heartbeat())
        elif msg_type == crypto.MSG_DISARM:
            self._apply(self.fsm.disarm(f"disarm by {operator or '?'}"))
        elif msg_type == crypto.MSG_KILL:
            self._log(f"authenticated KILL from {operator or '?'}")
            self._apply(self.fsm.kill("authenticated kill command"))
            self._wipe_keys("kill")
        else:
            self._log(f"unknown msg_type {msg_type}")

    def _apply(self, tr: Transition | None) -> None:
        if tr is None or not tr.allowed:
            return
        if self.fsm.state is State.FIRED and not self.keys_wiped:
            self._wipe_keys("FIRED")
            self.uart.write(b"EVENT:FIRED\n")

    # -- lifecycle -------------------------------------------------------
    def poll(self) -> int:
        """Consume radio inbox.  Returns number of frames handled."""
        frames = self.radio.receive(self.cfg.device_id)
        for fr in frames:
            if fr.startswith(crypto.KeyExchange.INIT_MAGIC):
                self._handle_kx(fr)
            else:
                self._handle_secure(fr)
        return len(frames)

    def emit_telemetry(self) -> None:
        frame = encode_frame(
            self.telemetry_seq, self.uptime_ms(), self.sample,
            self.fsm.state.value, self.telemetry_flags(),
        )
        self.telemetry_seq = (self.telemetry_seq + 1) & 0xFFFFFFFF
        self.uart.write(frame)

    def tick(self) -> None:
        now = self.clock.now()
        tr = self.fsm.tick()
        if tr is not None:
            self._apply(tr)
        while now >= self._next_telemetry:
            self.emit_telemetry()
            self._next_telemetry += self.cfg.telemetry_period_s

    def hard_kill(self, why: str = "physical kill line") -> None:
        """Wired kill input: no crypto, no radio, always available."""
        self._log(f"HARD KILL ({why})")
        self._apply(self.fsm.kill(why))
        self._wipe_keys("hard kill")


class GroundStation:
    def __init__(
        self,
        gcfg: GroundConfig,
        psk: bytes,
        clock: FakeClock,
        radio: FakeRadio,
        device_addr: str = "DEV-TEST-0001",
        ground_addr: str = "GROUND",
        psk_id: str = "TEST-RANGE-PSK-01",
    ):
        self.gcfg = gcfg
        self.clock = clock
        self.radio = radio
        self.device_addr = device_addr
        self.ground_addr = ground_addr
        self._psk_id = psk_id
        self._kx = crypto.KeyExchange(psk, psk_id)
        self._tx = None
        self._rx = None
        self._session = None
        self.link_established = False
        self.log: list[str] = []

    def _log(self, msg: str) -> None:
        self.log.append(f"[gs {self.clock.now():8.2f}s] {msg}")

    @property
    def ready(self) -> bool:
        return self._tx is not None and self._rx is not None

    def begin_key_exchange(self) -> None:
        init = self._kx.build_init()
        self.radio.send(self.device_addr, init, src=self.ground_addr)
        self._log("KX init sent")

    def complete_key_exchange(self) -> bool:
        frames = self.radio.receive(self.ground_addr)
        resp = next((f for f in frames if f.startswith(crypto.KeyExchange.RESP_MAGIC)), None)
        if resp is None:
            self._log("KX failed: no response")
            return False
        try:
            keys = self._kx.accept_response(resp)
        except crypto.CryptoError as e:
            self._log(f"KX failed: {e}")
            return False
        self._session = keys
        self._tx = keys.down()  # ground -> device
        self._rx = keys.up()     # device -> ground
        self.link_established = True
        self._log("session established")
        return True

    def _authorize(self, operator_id: str, token: bytes) -> bool:
        op = self.gcfg.operators.get(operator_id)
        if op is None:
            self._log(f"unknown operator {operator_id!r}")
            return False
        if not hmac.compare_digest(op.token, token):
            self._log(f"bad token for {operator_id!r}")
            return False
        return True

    def _send(self, msg_type: int, op: str, operator_id: str | None = None) -> bool:
        if not self.ready:
            self._log("tx refused: no session")
            return False
        frame = self._tx.seal(msg_type, _payload(op, operator_id))
        self.radio.send(self.device_addr, frame, src=self.ground_addr)
        return True

    # -- operator commands ----------------------------------------------
    def arm_confirm(self, operator_id: str, token: bytes) -> bool:
        if not self._authorize(operator_id, token):
            return False
        return self._send(crypto.MSG_ARM_CONFIRM, "arm_confirm", operator_id)

    def fire(self, operator_id: str, token: bytes) -> bool:
        if not self._authorize(operator_id, token):
            return False
        return self._send(crypto.MSG_FIRE, "fire", operator_id)

    def disarm(self, operator_id: str, token: bytes) -> bool:
        if not self._authorize(operator_id, token):
            return False
        return self._send(crypto.MSG_DISARM, "disarm", operator_id)

    def kill(self, operator_id: str, token: bytes) -> bool:
        if not self._authorize(operator_id, token):
            return False
        return self._send(crypto.MSG_KILL, "kill", operator_id)

    def heartbeat(self) -> bool:
        return self._send(crypto.MSG_HEARTBEAT, "heartbeat")


@dataclass
class SimHarness:
    """Wire device + ground station together.  Deterministic, no hardware."""

    cfg: DeviceConfig
    gcfg: GroundConfig
    psk: bytes
    clock: FakeClock = None
    radio: FakeRadio = None
    uart: UartMock = None
    device: DeviceController = None
    ground: GroundStation = None

    def __post_init__(self) -> None:
        if self.clock is None:
            self.clock = FakeClock()
        if self.radio is None:
            self.radio = FakeRadio(self.clock)
        if self.uart is None:
            self.uart = UartMock(self.clock)
        self.device = DeviceController(self.cfg, self.clock, self.radio, self.uart)
        self.device.provision_psk(self.psk)
        self.ground = GroundStation(
            self.gcfg, self.psk, self.clock, self.radio,
            device_addr=self.cfg.device_id, psk_id=self.cfg.psk_id,
        )

    def establish_link(self) -> bool:
        self.ground.begin_key_exchange()
        self.radio.flush()
        self.device.poll()
        self.radio.flush()
        ok = self.ground.complete_key_exchange()
        self.device.tick()
        return ok

    def deliver(self) -> None:
        self.radio.flush()
        self.device.poll()

    def advance(self, seconds: float, step: float = 0.1) -> None:
        remaining = seconds
        while remaining > 1e-9:
            dt = min(step, remaining)
            self.clock.advance(dt)
            remaining -= dt
            self.device.tick()

    def arm(self, op_a: str, tok_a: bytes, op_b: str, tok_b: bytes) -> bool:
        self.ground.arm_confirm(op_a, tok_a)
        self.deliver()
        self.ground.arm_confirm(op_b, tok_b)
        self.deliver()
        return self.device.fsm.state is State.ARMED

    def heartbeat_for(self, seconds: float, interval: float = 1.0) -> None:
        """Send heartbeats and tick the device for ``seconds`` of sim time."""
        remaining = seconds
        while remaining > 1e-9:
            self.ground.heartbeat()
            self.deliver()
            dt = min(interval, remaining)
            self.advance(dt)
            remaining -= dt
