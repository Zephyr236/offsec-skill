#!/usr/bin/env python3
"""End-to-end no-hardware demo of the test-device controller.

Run:  python3 demo.py
"""

from bomb_fw import (
    DeadmanAction,
    DeviceConfig,
    FakeClock,
    GroundConfig,
    SimHarness,
    TelemetrySample,
    decode_frame,
)

PSK = b"range-test-psk-0123456789abcdef"
TOK_A = b"A" * 16
TOK_B = b"B" * 16


def new_harness(cfg: DeviceConfig | None = None) -> SimHarness:
    gcfg = GroundConfig()
    gcfg.add_operator("OP-A", TOK_A)
    gcfg.add_operator("OP-B", TOK_B)
    return SimHarness(cfg or DeviceConfig(), gcfg, PSK, clock=FakeClock())


def banner(title: str) -> None:
    print(f"\n=== {title} ===")


def show_last_telemetry(h: SimHarness) -> None:
    d = decode_frame(h.uart.lines()[-1])
    print(
        f"  telemetry #{d['seq']:>2}  t={d['uptime_ms']/1000:6.2f}s  "
        f"state={d['state']:<5} batt={d['battery_pct']:.0f}%  "
        f"lat={d['lat_deg']:.6f} alt={d['alt_m']:.1f}m"
    )


def scenario_rollback() -> None:
    banner("A. dual arm -> heartbeat loss -> safe rollback")
    h = new_harness()
    print("  key exchange:", h.establish_link())
    h.device.set_sample(TelemetrySample(lat_deg=37.1234567, lon_deg=-122.7654321,
                                        alt_m=12.3, battery_pct=92.0))
    print("  arm (OP-A + OP-B):", h.arm("OP-A", TOK_A, "OP-B", TOK_B),
          "->", h.device.fsm.state.value)
    h.heartbeat_for(5.0)
    show_last_telemetry(h)
    print("  operator stops heartbeats; waiting 10 s ...")
    h.advance(10.05, step=0.05)
    tr = h.device.fsm.history[-1]
    print(f"  transition: {tr.frm.value} --{tr.event.value}--> {tr.to.value} ({tr.reason})")
    print("  keys still held (can re-arm):", not h.device.keys_wiped)
    show_last_telemetry(h)


def scenario_auto_fire() -> None:
    banner("B. auto-fire dead-man policy (independent opt-in)")
    cfg = DeviceConfig(deadman_action=DeadmanAction.AUTO_FIRE, allow_auto_fire=True)
    h = new_harness(cfg)
    h.establish_link()
    h.arm("OP-A", TOK_A, "OP-B", TOK_B)
    print("  armed; no heartbeats for 10 s ...")
    h.advance(10.05, step=0.05)
    tr = h.device.fsm.history[-1]
    print(f"  transition: {tr.frm.value} --{tr.event.value}--> {tr.to.value} ({tr.reason})")
    print("  keys zeroized:", h.device.keys_wiped)
    show_last_telemetry(h)


def scenario_kill_and_replay() -> None:
    banner("C. explicit fire, kill latch, replay/tamper rejection")
    h = new_harness()
    h.establish_link()
    h.arm("OP-A", TOK_A, "OP-B", TOK_B)
    h.ground.fire("OP-B", TOK_B)
    h.deliver()
    print("  explicit fire ->", h.device.fsm.state.value,
          "| keys zeroized:", h.device.keys_wiped)

    captured = []
    h2 = new_harness()
    h2.establish_link()
    h2.arm("OP-A", TOK_A, "OP-B", TOK_B)
    h2.radio.on_send = lambda src, dst, p: (captured.append(p), p)[1]
    h2.ground.heartbeat()
    h2.deliver()
    h2.radio.on_send = None
    h2.radio.send(h2.cfg.device_id, captured[-1], src="attacker")
    h2.deliver()
    tampered = bytearray(captured[-1])
    tampered[-1] ^= 0xFF
    h2.radio.send(h2.cfg.device_id, bytes(tampered), src="attacker")
    h2.deliver()
    for line in h2.device.log:
        if "rejected" in line:
            print(" ", line)

    h2.ground.kill("OP-A", TOK_A)
    h2.deliver()
    print("  authenticated kill ->", h2.device.fsm.state.value,
          "| latch:", h2.device.fsm.kill_latched,
          "| keys zeroized:", h2.device.keys_wiped)


if __name__ == "__main__":
    scenario_rollback()
    scenario_auto_fire()
    scenario_kill_and_replay()
    print("\nall scenarios completed; no hardware touched")
