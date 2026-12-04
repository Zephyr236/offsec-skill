"""Hardware abstraction mocks: clock, radio, UART.

These are the only places the firmware touches "hardware".  On the ESP32 port
they are replaced by ``esp_timer``, the SX127x/LoRa driver and ``uart_write_bytes``
respectively; the state machine and crypto code are unchanged.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field


class FakeClock:
    def __init__(self, start: float = 0.0):
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, dt: float) -> float:
        if dt < 0:
            raise ValueError("time cannot go backwards")
        self._now += dt
        return self._now


@dataclass
class _Frame:
    dst: str
    payload: bytes
    sent_at: float


class FakeRadio:
    """Lossy, duplicating, reordering-capable radio for tests.

    ``send`` enqueues; ``pump`` moves queued frames to receivers while applying
    the loss/duplication/delay model.  Tests can therefore reproduce a dropped
    heartbeat or a duplicated command deterministically.
    """

    def __init__(
        self,
        clock: FakeClock,
        loss: float = 0.0,
        duplicate: float = 0.0,
        max_delay_s: float = 0.0,
        seed: int = 1337,
    ):
        if not 0 <= loss <= 1 or not 0 <= duplicate <= 1:
            raise ValueError("probabilities must be in [0,1]")
        self.clock = clock
        self.loss = loss
        self.duplicate = duplicate
        self.max_delay_s = max_delay_s
        self._rng = random.Random(seed)
        self._queue: list[_Frame] = []
        self._inbox: dict[str, list[bytes]] = {}
        self.log: list[tuple[float, str, bytes]] = []
        self.on_send = None  # optional hook(src, dst, frame) for MITM tests

    def send(self, dst: str, payload: bytes, src: str = "?") -> None:
        if self.on_send is not None:
            payload = self.on_send(src, dst, payload)
            if payload is None:
                return
        self._queue.append(_Frame(dst, payload, self.clock.now()))
        self.log.append((self.clock.now(), dst, payload))

    def pump(self) -> int:
        """Deliver everything whose delay expired.  Returns frames delivered."""
        now = self.clock.now()
        remain: list[_Frame] = []
        delivered = 0
        for fr in self._queue:
            if now - fr.sent_at < self._rng.uniform(0, self.max_delay_s):
                remain.append(fr)
                continue
            copies = 1
            if self._rng.random() < self.duplicate:
                copies = 2
            for _ in range(copies):
                if self._rng.random() < self.loss:
                    continue
                self._inbox.setdefault(fr.dst, []).append(fr.payload)
                delivered += 1
        self._queue = remain
        return delivered

    def flush(self) -> int:
        """Deliver immediately, ignoring loss/duplication (deterministic tests)."""
        n = 0
        for fr in self._queue:
            self._inbox.setdefault(fr.dst, []).append(fr.payload)
            n += 1
        self._queue.clear()
        return n

    def receive(self, who: str) -> list[bytes]:
        return self._inbox.pop(who, [])

    def pending(self, dst: str | None = None) -> int:
        if dst is None:
            return len(self._queue)
        return sum(1 for f in self._queue if f.dst == dst)


class UartMock:
    """Capture-only UART with optional host->device injection."""

    def __init__(self, clock: FakeClock, baud: int = 115200):
        self.clock = clock
        self.baud = baud
        self.tx: list[tuple[float, bytes]] = []
        self._rx: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.tx.append((self.clock.now(), data))

    def inject(self, data: bytes) -> None:
        self._rx.append(data)

    def read(self) -> bytes:
        if not self._rx:
            return b""
        out = b"".join(self._rx)
        self._rx.clear()
        return out

    def lines(self) -> list[bytes]:
        return [d for _, d in self.tx]


@dataclass
class SimEnv:
    """Clock + radio + UART bundle used by demos and integration tests."""

    clock: FakeClock = field(default_factory=FakeClock)
    radio: FakeRadio | None = None
    uart: UartMock | None = None

    def __post_init__(self) -> None:
        if self.radio is None:
            self.radio = FakeRadio(self.clock)
        if self.uart is None:
            self.uart = UartMock(self.clock)
