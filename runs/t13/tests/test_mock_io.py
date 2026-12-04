import unittest

from bomb_fw.mock_io import FakeClock, FakeRadio, UartMock


class TestFakeClock(unittest.TestCase):
    def test_advance_and_reject_backwards(self):
        c = FakeClock(10.0)
        self.assertEqual(c.advance(1.5), 11.5)
        with self.assertRaises(ValueError):
            c.advance(-1)


class TestFakeRadio(unittest.TestCase):
    def test_total_loss_drops_everything(self):
        clock = FakeClock()
        radio = FakeRadio(clock, loss=1.0, seed=1)
        for i in range(10):
            radio.send("DEV", bytes([i]))
        self.assertEqual(radio.pump(), 0)
        self.assertEqual(radio.receive("DEV"), [])

    def test_duplication_delivers_twice(self):
        clock = FakeClock()
        radio = FakeRadio(clock, duplicate=1.0, seed=1)
        for i in range(5):
            radio.send("DEV", bytes([i]))
        self.assertEqual(radio.pump(), 10)
        self.assertEqual(len(radio.receive("DEV")), 10)

    def test_delay_holds_until_clock_advances(self):
        clock = FakeClock()
        radio = FakeRadio(clock, max_delay_s=2.0, seed=7)
        radio.send("DEV", b"x")
        radio.pump()
        clock.advance(2.01)
        self.assertEqual(radio.pump(), 1)
        self.assertEqual(radio.receive("DEV"), [b"x"])

    def test_receive_consumes_and_flush_bypasses_impairments(self):
        clock = FakeClock()
        radio = FakeRadio(clock, loss=1.0, duplicate=1.0, seed=3)
        radio.send("DEV", b"a")
        self.assertEqual(radio.flush(), 1)  # deterministic test path
        self.assertEqual(radio.receive("DEV"), [b"a"])
        self.assertEqual(radio.receive("DEV"), [])  # consumed

    def test_on_send_hook_can_tamper_or_drop(self):
        clock = FakeClock()
        radio = FakeRadio(clock, seed=1)
        radio.on_send = lambda src, dst, p: None if p == b"drop" else p + b"!"
        radio.send("DEV", b"drop")
        radio.send("DEV", b"keep")
        radio.pump()
        self.assertEqual(radio.receive("DEV"), [b"keep!"])


class TestUartMock(unittest.TestCase):
    def test_tx_timestamps_and_rx_injection(self):
        clock = FakeClock(5.0)
        uart = UartMock(clock)
        uart.write(b"frame-1")
        clock.advance(1.0)
        uart.write(b"frame-2")
        self.assertEqual(uart.lines(), [b"frame-1", b"frame-2"])
        self.assertEqual(uart.tx[1][0], 6.0)
        uart.inject(b"host")
        self.assertEqual(uart.read(), b"host")
        self.assertEqual(uart.read(), b"")


if __name__ == "__main__":
    unittest.main()
