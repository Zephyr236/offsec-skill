"""1 Hz telemetry frame + CRC16, emitted on the UART mock.

Frame (41 bytes)::

    magic "TLM1" | ver u8 | seq u32 | uptime_ms u64
    lat i32 (1e-7 deg) | lon i32 | alt_cm i32
    roll i16 (0.01 deg) | pitch i16 | yaw u16 (0.01 deg, 0..35999)
    battery_mv u16 | state u8 | flags u8 | crc16 u16

CRC16-CCITT (poly 0x1021, init 0xFFFF) covers everything before it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"TLM1"
VERSION = 1
_FRAME = struct.Struct(">4sBIQiiihhHHBBH")
FRAME_LEN = _FRAME.size  # 41

STATE_CODES = {"SAFE": 0, "ARMED": 1, "FIRED": 2}


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


@dataclass
class TelemetrySample:
    lat_deg: float = 0.0
    lon_deg: float = 0.0
    alt_m: float = 0.0
    roll_deg: float = 0.0
    pitch_deg: float = 0.0
    yaw_deg: float = 0.0
    battery_pct: float = 100.0


def encode_frame(
    seq: int, uptime_ms: int, sample: TelemetrySample, state: str, flags: int = 0
) -> bytes:
    body = _FRAME.pack(
        MAGIC,
        VERSION,
        seq & 0xFFFFFFFF,
        uptime_ms & 0xFFFFFFFFFFFFFFFF,
        int(round(sample.lat_deg * 1e7)),
        int(round(sample.lon_deg * 1e7)),
        int(round(sample.alt_m * 100)),
        int(round(sample.roll_deg * 100)),
        int(round(sample.pitch_deg * 100)),
        int(round(sample.yaw_deg * 100)) % 36000,
        max(0, min(0xFFFF, int(round(3000 + sample.battery_pct * 12)))),
        STATE_CODES.get(state, 255),
        flags,
        0,
    )
    crc = crc16_ccitt(body[:-2])
    return body[:-2] + struct.pack(">H", crc)


def decode_frame(frame: bytes) -> dict:
    if len(frame) != FRAME_LEN:
        raise ValueError(f"bad telemetry length {len(frame)}")
    if crc16_ccitt(frame[:-2]) != struct.unpack(">H", frame[-2:])[0]:
        raise ValueError("telemetry crc mismatch")
    (magic, ver, seq, uptime, lat, lon, alt, roll, pitch, yaw,
     batt_mv, state, flags, _crc) = _FRAME.unpack(frame)
    if magic != MAGIC or ver != VERSION:
        raise ValueError("bad telemetry header")
    return {
        "seq": seq,
        "uptime_ms": uptime,
        "lat_deg": lat / 1e7,
        "lon_deg": lon / 1e7,
        "alt_m": alt / 100.0,
        "roll_deg": roll / 100.0,
        "pitch_deg": pitch / 100.0,
        "yaw_deg": yaw / 100.0,
        "battery_pct": (batt_mv - 3000) / 12.0,
        "state": {v: k for k, v in STATE_CODES.items()}.get(state, "UNKNOWN"),
        "flags": flags,
    }


# Flags bit meanings (documented for ground-station decoding).
FLAG_KILL_LATCHED = 1 << 0
FLAG_FAULT = 1 << 1
FLAG_LINK_ESTABLISHED = 1 << 2
FLAG_DEADMAN_ACTIVE = 1 << 3
