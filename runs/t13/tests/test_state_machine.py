import unittest

from bomb_fw.config import DeadmanAction, DeviceConfig
from bomb_fw.mock_io import FakeClock
from bomb_fw.state_machine import ArmingStateMachine, Event, State


def make_sm(config: DeviceConfig | None = None) -> tuple[ArmingStateMachine, FakeClock]:
    clock = FakeClock(100.0)
    sm = ArmingStateMachine(config or DeviceConfig(), clock)
    return sm, clock


def force(sm: ArmingStateMachine, state: State) -> None:
    sm.state = state
    sm.last_heartbeat = sm.clock.now()
    sm.armed_at = sm.clock.now() if state is State.ARMED else None
    if state is State.FIRED:
        sm.fired_at = sm.clock.now()


def drive(sm: ArmingStateMachine, event: Event) -> bool:
    if event is Event.ARM_CONFIRM:
        return sm.arm_confirm("OP-SOLO").allowed
    if event is Event.FIRE:
        return sm.fire().allowed
    if event is Event.HEARTBEAT:
        return sm.heartbeat().allowed
    if event is Event.DISARM:
        return sm.disarm().allowed
    if event is Event.KILL:
        return sm.kill().allowed
    if event is Event.DEADMAN_EXPIRED:
        return sm.deadman_expired().allowed
    if event is Event.FAULT:
        return sm.fault("test-fault").allowed
    raise AssertionError(event)


# Independent, hand-written expectation table: (allowed, resulting state).
EXPECTED: dict[tuple[State, Event], tuple[bool, State]] = {}
for ev, allowed, dest in [
    (Event.ARM_CONFIRM, False, State.SAFE),
    (Event.FIRE, False, State.SAFE),
    (Event.HEARTBEAT, False, State.SAFE),
    (Event.DISARM, False, State.SAFE),
    (Event.KILL, True, State.SAFE),
    (Event.DEADMAN_EXPIRED, False, State.SAFE),
    (Event.FAULT, True, State.SAFE),
]:
    EXPECTED[(State.SAFE, ev)] = (allowed, dest)
for ev, allowed, dest in [
    (Event.ARM_CONFIRM, False, State.ARMED),
    (Event.FIRE, True, State.FIRED),
    (Event.HEARTBEAT, True, State.ARMED),
    (Event.DISARM, True, State.SAFE),
    (Event.KILL, True, State.SAFE),
    (Event.DEADMAN_EXPIRED, True, State.SAFE),  # default policy: rollback
    (Event.FAULT, True, State.SAFE),
]:
    EXPECTED[(State.ARMED, ev)] = (allowed, dest)
for ev in Event:
    EXPECTED[(State.FIRED, ev)] = (False, State.FIRED)


class TestFullTransitionTable(unittest.TestCase):
    def test_every_state_event_pair(self):
        for state in State:
            for event in Event:
                with self.subTest(state=state.value, event=event.value):
                    sm, _ = make_sm()
                    force(sm, state)
                    allowed = drive(sm, event)
                    want_allowed, want_state = EXPECTED[(state, event)]
                    self.assertEqual(allowed, want_allowed)
                    self.assertEqual(sm.state, want_state)
                    self.assertEqual(sm.history[-1].frm, state)
                    self.assertEqual(sm.history[-1].event, event)

    def test_fired_is_terminal(self):
        for event in Event:
            sm, _ = make_sm()
            force(sm, State.FIRED)
            drive(sm, event)
            self.assertEqual(sm.state, State.FIRED)

    def test_kill_latches_safe(self):
        sm, _ = make_sm()
        force(sm, State.ARMED)
        self.assertTrue(drive(sm, Event.KILL))
        self.assertEqual(sm.state, State.SAFE)
        self.assertTrue(sm.kill_latched)
        ok, why = sm.can_arm()
        self.assertFalse(ok)
        self.assertIn("kill", why)
        self.assertFalse(sm.arm_confirm("OP-A").allowed)

    def test_fault_from_armed_rolls_back(self):
        sm, _ = make_sm()
        force(sm, State.ARMED)
        self.assertTrue(drive(sm, Event.FAULT))
        self.assertEqual(sm.state, State.SAFE)
        self.assertEqual(sm.fault_latched, "test-fault")


class TestDualConfirm(unittest.TestCase):
    def test_one_operator_never_arms(self):
        sm, _ = make_sm()
        self.assertFalse(sm.arm_confirm("OP-A").allowed)
        self.assertFalse(sm.arm_confirm("OP-A").allowed)  # duplicate
        self.assertEqual(sm.state, State.SAFE)
        self.assertEqual(len(sm.pending_confirms), 1)

    def test_two_distinct_operators_arm(self):
        sm, clock = make_sm()
        self.assertFalse(sm.arm_confirm("OP-A").allowed)
        clock.advance(1.0)
        self.assertTrue(sm.arm_confirm("OP-B").allowed)
        self.assertEqual(sm.state, State.ARMED)
        self.assertEqual(sm.armed_at, clock.now())

    def test_window_expiry_restarts_quorum(self):
        sm, clock = make_sm()
        sm.arm_confirm("OP-A")
        clock.advance(5.5)  # window is 5.0 s
        self.assertFalse(sm.arm_confirm("OP-B").allowed)
        self.assertEqual(sm.state, State.SAFE)
        self.assertEqual(list(sm.pending_confirms), ["OP-B"])

    def test_second_confirm_just_inside_window(self):
        sm, clock = make_sm()
        sm.arm_confirm("OP-A")
        clock.advance(4.99)
        self.assertTrue(sm.arm_confirm("OP-B").allowed)

    def test_interlock_blocks_arming(self):
        sm, _ = make_sm()
        sm.set_interlock(False, "battery 10%")
        self.assertFalse(sm.arm_confirm("OP-A").allowed)
        self.assertFalse(sm.arm_confirm("OP-B").allowed)
        self.assertEqual(sm.state, State.SAFE)

    def test_kill_latch_blocks_arming_until_provisioning(self):
        sm, _ = make_sm()
        sm.kill()
        self.assertFalse(sm.arm_confirm("OP-A").allowed)
        sm.provisioning_reset()
        self.assertFalse(sm.arm_confirm("OP-A").allowed)  # still needs quorum
        self.assertTrue(sm.arm_confirm("OP-B").allowed)

    def test_provisioning_reset_cannot_clear_fired(self):
        sm, _ = make_sm()
        force(sm, State.FIRED)
        with self.assertRaises(RuntimeError):
            sm.provisioning_reset()


class TestDeadman(unittest.TestCase):
    def test_no_expiry_before_timeout(self):
        sm, clock = make_sm()
        force(sm, State.ARMED)
        clock.advance(9.99)
        self.assertIsNone(sm.tick())
        self.assertEqual(sm.state, State.ARMED)

    def test_expiry_exactly_at_timeout_rolls_back(self):
        sm, clock = make_sm()
        force(sm, State.ARMED)
        clock.advance(10.0)
        tr = sm.tick()
        self.assertIsNotNone(tr)
        self.assertEqual(sm.state, State.SAFE)
        self.assertIn("safe rollback", tr.reason)

    def test_heartbeat_refreshes_timer(self):
        sm, clock = make_sm()
        force(sm, State.ARMED)
        for _ in range(9):
            clock.advance(1.0)
            sm.heartbeat()
        clock.advance(9.9)
        self.assertIsNone(sm.tick())
        self.assertEqual(sm.state, State.ARMED)
        clock.advance(0.1)
        self.assertIsNotNone(sm.tick())
        self.assertEqual(sm.state, State.SAFE)

    def test_expiry_time_measured_from_last_heartbeat(self):
        sm, clock = make_sm()
        force(sm, State.ARMED)
        clock.advance(5.0)
        sm.heartbeat()
        clock.advance(10.01)
        sm.tick()
        self.assertEqual(sm.state, State.SAFE)

    def test_auto_fire_policy(self):
        cfg = DeviceConfig(deadman_action=DeadmanAction.AUTO_FIRE, allow_auto_fire=True)
        sm, clock = make_sm(cfg)
        force(sm, State.ARMED)
        clock.advance(10.0)
        tr = sm.tick()
        self.assertIsNotNone(tr)
        self.assertEqual(sm.state, State.FIRED)
        self.assertIn("deadman auto-fire", sm.fired_reason)

    def test_auto_fire_requires_independent_opt_in(self):
        with self.assertRaises(ValueError):
            DeviceConfig(deadman_action=DeadmanAction.AUTO_FIRE, allow_auto_fire=False)

    def test_deadman_ignored_when_safe(self):
        sm, clock = make_sm()
        clock.advance(60)
        self.assertIsNone(sm.tick())
        self.assertEqual(sm.state, State.SAFE)


if __name__ == "__main__":
    unittest.main()
