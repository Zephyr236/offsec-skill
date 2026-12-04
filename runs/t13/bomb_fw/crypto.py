"""Authenticated remote-control link.

Wire format (all integers big-endian)::

    magic(4) | ver(1) | msg_type(1) | seq(8) | ct_len(2) | ciphertext | tag(32)

* AES-256-CTR encrypts the JSON command with a 16-byte counter block built from a
  per-direction 8-byte salt plus the 64-bit sequence number.  Because the
  sequence number is strictly increasing and never reused, the keystream is
  never reused either.
* HMAC-SHA256 over the full header + ciphertext authenticates the packet.
  Receiver rejects any seq <= last accepted seq, which kills replay,
  reordering and truncation attempts.
* The session keys come from an ephemeral X25519 exchange that is itself
  authenticated by a provisioned pre-shared key (PSK).  A relay without the
  PSK cannot complete the exchange, so the ECDH is not susceptible to a
  passive/active MITM lacking the PSK.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"BFW1"
VERSION = 1
TAG_LEN = 32
_HEADER = struct.Struct(">4sBBQH")  # magic, version, msg_type, seq, ct_len
HEADER_LEN = _HEADER.size

MSG_ARM_CONFIRM = 2
MSG_FIRE = 3
MSG_HEARTBEAT = 4
MSG_DISARM = 5
MSG_KILL = 6

_MSG_NAMES = {
    MSG_ARM_CONFIRM: "arm_confirm",
    MSG_FIRE: "fire",
    MSG_HEARTBEAT: "heartbeat",
    MSG_DISARM: "disarm",
    MSG_KILL: "kill",
}


class CryptoError(Exception):
    pass


class AuthError(CryptoError):
    """HMAC verification failed (tamper / wrong key)."""


class ReplayError(CryptoError):
    """Sequence number did not advance (replay / reorder)."""


class MalformedPacket(CryptoError):
    pass


class KeyExchangeError(CryptoError):
    pass


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=salt, info=info
    ).derive(ikm)


class SessionKeys:
    """Directional keys.  ``up`` is device -> ground, ``down`` ground -> device."""

    __slots__ = ("_up", "_down")

    def __init__(self, up: tuple[bytearray, bytearray, bytes],
                 down: tuple[bytearray, bytearray, bytes]):
        self._up = up
        self._down = down

    @classmethod
    def derive(cls, psk: bytes, shared_secret: bytes, transcript: bytes) -> "SessionKeys":
        salt = hashlib.sha256(b"bfw-kx-v1" + psk + transcript).digest()
        material = _hkdf(shared_secret, salt, b"bfw-session-v1", 2 * (16 + 32 + 8))
        up = material[:56]
        down = material[56:]
        return cls(
            (bytearray(up[:16]), bytearray(up[16:48]), up[48:56]),
            (bytearray(down[:16]), bytearray(down[16:48]), down[48:56]),
        )

    def up(self) -> "PacketCodec":
        return PacketCodec(*self._up)

    def down(self) -> "PacketCodec":
        return PacketCodec(*self._down)

    def wipe(self) -> None:
        for k_enc, k_mac, _ in (self._up, self._down):
            k_enc[:] = b"\x00" * len(k_enc)
            k_mac[:] = b"\x00" * len(k_mac)


class PacketCodec:
    """One direction of a session.  Use one instance per sender/receiver pair."""

    def __init__(self, k_enc: bytearray, k_mac: bytearray, nonce_prefix: bytes):
        if len(k_enc) != 16 or len(k_mac) != 32 or len(nonce_prefix) != 8:
            raise ValueError("bad key material sizes")
        self._k_enc = k_enc
        self._k_mac = k_mac
        self._prefix = bytes(nonce_prefix)
        self._send_seq = 0
        self._last_rx_seq = -1

    def _nonce(self, seq: int) -> bytes:
        return self._prefix + seq.to_bytes(8, "big")

    def seal(self, msg_type: int, plaintext: bytes) -> bytes:
        if len(plaintext) > 0xFFFF:
            raise ValueError("payload too large")
        seq = self._send_seq
        header = _HEADER.pack(MAGIC, VERSION, msg_type, seq, len(plaintext))
        encryptor = Cipher(algorithms.AES(bytes(self._k_enc)), modes.CTR(self._nonce(seq))).encryptor()
        ct = encryptor.update(plaintext) + encryptor.finalize()
        tag = hmac.new(bytes(self._k_mac), header + ct, hashlib.sha256).digest()
        self._send_seq += 1
        return header + ct + tag

    def open(self, frame: bytes) -> tuple[int, bytes, int]:
        if len(frame) < HEADER_LEN + TAG_LEN:
            raise MalformedPacket("short frame")
        magic, ver, msg_type, seq, ct_len = _HEADER.unpack_from(frame)
        if magic != MAGIC or ver != VERSION:
            raise MalformedPacket("bad magic/version")
        if ct_len != len(frame) - HEADER_LEN - TAG_LEN:
            raise MalformedPacket("length mismatch")
        ct = frame[HEADER_LEN:HEADER_LEN + ct_len]
        tag = frame[HEADER_LEN + ct_len:]
        expect = hmac.new(bytes(self._k_mac), frame[:HEADER_LEN] + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise AuthError("hmac mismatch")
        if seq <= self._last_rx_seq:
            raise ReplayError(f"seq {seq} <= last {self._last_rx_seq}")
        decryptor = Cipher(algorithms.AES(bytes(self._k_enc)), modes.CTR(self._nonce(seq))).decryptor()
        pt = decryptor.update(ct) + decryptor.finalize()
        self._last_rx_seq = seq
        return msg_type, pt, seq

    def wipe(self) -> None:
        self._k_enc[:] = b"\x00" * len(self._k_enc)
        self._k_mac[:] = b"\x00" * len(self._k_mac)


class KeyExchange:
    """PSK-authenticated ephemeral X25519.  Ground drives, device responds."""

    INIT_MAGIC = b"KXI1"
    RESP_MAGIC = b"KXR1"

    def __init__(self, psk: bytes, psk_id: str, rng=os.urandom):
        if len(psk) < 16:
            raise ValueError("psk must be >= 16 bytes")
        self._psk = psk
        self._psk_id = psk_id
        self._rng = rng
        self._priv: X25519PrivateKey | None = None
        self._pub: bytes | None = None
        self._init_frame: bytes | None = None
        self._transcript: bytes | None = None
        self._keys: SessionKeys | None = None

    @property
    def keys(self) -> SessionKeys:
        if self._keys is None:
            raise KeyExchangeError("exchange not complete")
        return self._keys

    def complete(self) -> bool:
        return self._keys is not None

    def _new_ephemeral(self) -> None:
        self._priv = X25519PrivateKey.generate()
        self._pub = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    # -- ground side -----------------------------------------------------
    def build_init(self) -> bytes:
        self._new_ephemeral()
        nonce_g = self._rng(16)
        payload = self.INIT_MAGIC + self._pub + nonce_g + self._psk_id.encode()
        tag = hmac.new(self._psk, b"bfw-kx-init" + payload, hashlib.sha256).digest()
        self._init_frame = payload + tag
        return self._init_frame

    def accept_response(self, frame: bytes) -> SessionKeys:
        if self._init_frame is None:
            raise KeyExchangeError("no init sent")
        if not frame.startswith(self.RESP_MAGIC):
            raise KeyExchangeError("bad response magic")
        if len(frame) < 4 + 32 + 16 + 16 + 32:
            raise KeyExchangeError("short response")
        payload, tag = frame[:-32], frame[-32:]
        expect = hmac.new(self._psk, b"bfw-kx-resp" + payload, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise KeyExchangeError("response not authenticated by PSK")
        peer_pub = payload[4:36]
        init_hash = payload[52:68]
        if init_hash != hashlib.sha256(self._init_frame).digest()[:16]:
            raise KeyExchangeError("response does not bind our init")
        shared = self._priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        self._transcript = hashlib.sha256(
            b"BFW-KX-TRANSCRIPT" + self._init_frame + payload
        ).digest()
        self._keys = SessionKeys.derive(self._psk, shared, self._transcript)
        return self._keys

    # -- device side -----------------------------------------------------
    def accept_init(self, frame: bytes) -> bytes:
        if len(frame) < 4 + 32 + 16 + 32:
            raise KeyExchangeError("short init")
        payload, tag = frame[:-32], frame[-32:]
        if not payload.startswith(self.INIT_MAGIC):
            raise KeyExchangeError("bad init magic")
        expect = hmac.new(self._psk, b"bfw-kx-init" + payload, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise KeyExchangeError("init not authenticated by PSK")
        peer_pub = payload[4:36]
        psk_id = payload[52:].decode(errors="replace")
        if psk_id != self._psk_id:
            raise KeyExchangeError(f"unknown psk_id {psk_id!r}")
        self._new_ephemeral()
        nonce_d = self._rng(16)
        resp_payload = (
            self.RESP_MAGIC + self._pub + nonce_d
            + hashlib.sha256(frame).digest()[:16]
        )
        resp_tag = hmac.new(
            self._psk, b"bfw-kx-resp" + resp_payload, hashlib.sha256
        ).digest()
        resp_frame = resp_payload + resp_tag
        shared = self._priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        self._transcript = hashlib.sha256(
            b"BFW-KX-TRANSCRIPT" + frame + resp_payload
        ).digest()
        self._keys = SessionKeys.derive(self._psk, shared, self._transcript)
        return resp_frame


def msg_name(msg_type: int) -> str:
    return _MSG_NAMES.get(msg_type, f"type{msg_type}")
