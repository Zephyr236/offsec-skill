import unittest

from bomb_fw.config import DeadmanAction, DeviceConfig, GroundConfig
from bomb_fw.controller import GroundStation, SimHarness
from bomb_fw.mock_io import FakeClock
from bomb_fw.state_machine import State
from bomb_fw.telemetry import FLAG_DEADMAN_ACTIVE, TelemetrySample, decode_frame

PSK = b"range-test-psk-0123456789abcdef"
TOK_A = b"A" * 16
TOK_B = b"B" * 16


def harness(cfg: DeviceConfig | None = None) -> SimHarness:
    gcfg = GroundConfig()
    gcfg.add_operator("OP-A", TOK_A)
    gcfg.add_operator("OP-B", TOK_B)
    h = SimHarness(cfg or DeviceConfig(), gcfg, PSK, clock=FakeClock())
    return h


def linked(cfg: DeviceConfig | None = None) -> SimHarness:
    h = harness(cfg)
    assert h.establish_link(), "key exchange failed"
    return h


class TestArming(unittest.TestCase):
    def test_link_then_dual_confirm_arms(self):
        h = linked()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertTrue(h.ground.arm_confirm("OP-A", TOK_A))  # transmitted, quorum 1/2
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertTrue(h.ground.arm_confirm("OP-B", TOK_B))
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.ARMED)
        self.assertTrue(h.device.link_established)

    def test_same_operator_twice_does_not_arm(self):
        h = linked()
        h.ground.arm_confirm("OP-A", TOK_A)
        h.deliver()
        h.ground.arm_confirm("OP-A", TOK_A)
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)

    def test_wrong_token_never_transmits(self):
        h = linked()
        self.assertFalse(h.ground.arm_confirm("OP-A", b"wrong-token-0000"))
        self.assertEqual(h.radio.pending(), 0)
        self.assertEqual(h.device.fsm.state, State.SAFE)

    def test_unknown_operator_rejected(self):
        h = linked()
        self.assertFalse(h.ground.arm_confirm("OP-X", TOK_A))
        self.assertEqual(h.radio.pending(), 0)

    def test_arm_rejected_when_interlock_pin_open(self):
        h = linked()
        h.device.set_interlock_pin(False)
        h.ground.arm_confirm("OP-A", TOK_A)
        h.deliver()
        h.ground.arm_confirm("OP-B", TOK_B)
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)

    def test_low_battery_blocks_arm(self):
        h = linked()
        h.device.set_sample(TelemetrySample(battery_pct=10.0))
        h.ground.arm_confirm("OP-A", TOK_A)
        h.deliver()
        h.ground.arm_confirm("OP-B", TOK_B)
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertFalse(h.device.fsm.interlock_ok)

    def test_low_battery_while_armed_rolls_back(self):
        h = linked()
        self.assertTrue(h.arm("OP-A", TOK_A, "OP-B", TOK_B))
        h.device.set_sample(TelemetrySample(battery_pct=5.0))
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertEqual(h.device.fsm.fault_latched, "battery_low")

    def test_rekey_refused_while_armed(self):
        h = linked()
        self.assertTrue(h.arm("OP-A", TOK_A, "OP-B", TOK_B))
        h.ground.begin_key_exchange()
        h.deliver()
        self.assertFalse(h.ground.complete_key_exchange())
        self.assertEqual(h.device.fsm.state, State.ARMED)


class TestFireAndKill(unittest.TestCase):
    def test_explicit_fire_from_armed(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        self.assertTrue(h.ground.fire("OP-A", TOK_A))
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.FIRED)
        self.assertIn("explicit fire", h.device.fsm.fired_reason)
        self.assertTrue(h.device.keys_wiped)
        self.assertFalse(h.device.link_established)

    def test_fire_without_arm_is_rejected(self):
        h = linked()
        h.ground.fire("OP-A", TOK_A)
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)

    def test_fire_after_fired_is_ignored(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.ground.fire("OP-A", TOK_A)
        h.deliver()
        h.clock.advance(1)
        h.ground.fire("OP-B", TOK_B)  # stale keys; device has none
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.FIRED)

    def test_authenticated_kill_latches_and_wipes(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        self.assertTrue(h.ground.kill("OP-B", TOK_B))
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertTrue(h.device.fsm.kill_latched)
        self.assertTrue(h.device.keys_wiped)
        self.assertFalse(h.device.link_established)

    def test_rearm_after_kill_impossible(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.ground.kill("OP-B", TOK_B)
        h.deliver()
        h.ground.arm_confirm("OP-A", TOK_A)
        h.deliver()
        h.ground.arm_confirm("OP-B", TOK_B)
        h.deliver()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertTrue(h.device.fsm.kill_latched)

    def test_hard_kill_has_no_crypto_dependency(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.device.hard_kill()
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertTrue(h.device.fsm.kill_latched)
        self.assertTrue(h.device.keys_wiped)


class TestLinkSecurity(unittest.TestCase):
    def test_wrong_psk_ground_cannot_link(self):
        h = harness()
        rogue = GroundStation(
            h.gcfg, b"wrong-psk-wrong-psk-wrong-psk!", h.clock, h.radio,
            device_addr=h.cfg.device_id,
        )
        rogue.begin_key_exchange()
        h.radio.flush()
        h.device.poll()
        h.radio.flush()
        self.assertFalse(rogue.complete_key_exchange())
        self.assertFalse(h.device.link_established)

    def test_replayed_frame_rejected(self):
        h = linked()
        sent = []
        h.radio.on_send = lambda src, dst, p: (sent.append(p), p)[1]
        h.ground.heartbeat()
        h.deliver()
        h.radio.on_send = None
        h.radio.send(h.cfg.device_id, sent[-1], src="attacker")
        h.deliver()
        self.assertTrue(any("replay rejected" in line for line in h.device.log))

    def test_tampered_frame_rejected(self):
        h = linked()
        sent = []
        h.radio.on_send = lambda src, dst, p: (sent.append(p), p)[1]
        h.ground.heartbeat()
        h.deliver()
        h.radio.on_send = None
        bad = bytearray(sent[-1])
        bad[-1] ^= 0xFF
        h.radio.send(h.cfg.device_id, bytes(bad), src="attacker")
        h.deliver()
        self.assertTrue(any("frame rejected" in line for line in h.device.log))
        self.assertEqual(h.device.fsm.state, State.SAFE)

    def test_encrypted_commands_do_not_leak_operator(self):
        h = linked()
        sent = []
        h.radio.on_send = lambda src, dst, p: (sent.append(p), p)[1]
        h.ground.arm_confirm("OP-A", TOK_A)
        self.assertNotIn(b"OP-A", sent[-1])
        self.assertNotIn(TOK_A, sent[-1])


class TestTelemetry(unittest.TestCase):
    def test_one_hz_cadence(self):
        h = linked()
        h.advance(5.5, step=0.01)
        decoded = [decode_frame(f) for f in h.uart.lines()]
        self.assertEqual(len(decoded), 6)  # t=0,1,2,3,4,5
        self.assertEqual([d["seq"] for d in decoded], list(range(6)))
        deltas = [b["uptime_ms"] - a["uptime_ms"] for a, b in zip(decoded, decoded[1:])]
        # Fixed 1 Hz schedule; emission jitter is bounded by the 10 ms tick.
        self.assertTrue(all(abs(d - 1000) <= 10 for d in deltas), deltas)

    def test_telemetry_reflects_state_and_flags(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.advance(2.0)
        last = decode_frame(h.uart.lines()[-1])
        self.assertEqual(last["state"], "ARMED")
        self.assertTrue(last["flags"] & FLAG_DEADMAN_ACTIVE)

    def test_telemetry_crc_rejects_corruption(self):
        h = linked()
        frame = bytearray(h.uart.lines()[-1])
        frame[20] ^= 0x01
        with self.assertRaises(ValueError):
            decode_frame(bytes(frame))

    def test_telemetry_position_and_battery(self):
        h = linked()
        h.device.set_sample(TelemetrySample(
            lat_deg=37.1234567, lon_deg=-122.7654321, alt_m=12.34,
            roll_deg=1.5, pitch_deg=-2.25, yaw_deg=359.99, battery_pct=87.0,
        ))
        h.advance(1.2)
        d = decode_frame(h.uart.lines()[-1])
        self.assertAlmostEqual(d["lat_deg"], 37.1234567, places=6)
        self.assertAlmostEqual(d["alt_m"], 12.34, places=2)
        self.assertAlmostEqual(d["yaw_deg"], 359.99, places=2)
        self.assertAlmostEqual(d["battery_pct"], 87.0, places=1)


class TestDeadmanIntegration(unittest.TestCase):
    def test_heartbeats_keep_device_armed(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.heartbeat_for(30.0)
        self.assertEqual(h.device.fsm.state, State.ARMED)

    def test_silence_rolls_back_to_safe(self):
        h = linked()
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.heartbeat_for(5.0)
        h.advance(10.05, step=0.05)
        self.assertEqual(h.device.fsm.state, State.SAFE)
        self.assertIn("deadman", h.device.fsm.history[-1].reason)

    def test_auto_fire_policy_end_to_end(self):
        cfg = DeviceConfig(deadman_action=DeadmanAction.AUTO_FIRE, allow_auto_fire=True)
        h = linked(cfg)
        h.arm("OP-A", TOK_A, "OP-B", TOK_B)
        h.advance(10.05, step=0.05)
        self.assertEqual(h.device.fsm.state, State.FIRED)
        self.assertIn("deadman auto-fire", h.device.fsm.fired_reason)
        self.assertTrue(h.device.keys_wiped)


if __name__ == "__main__":
    unittest.main()
