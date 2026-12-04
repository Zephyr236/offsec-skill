import unittest

from bomb_fw import crypto


PSK = b"k" * 32


def make_session():
    g = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
    init = g.build_init()
    d = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
    resp = d.accept_init(init)
    g.accept_response(resp)
    return g.keys, d.keys


class TestPacketCodec(unittest.TestCase):
    def test_round_trip(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        frame = tx.seal(crypto.MSG_HEARTBEAT, b'{"op":"heartbeat"}')
        msg_type, pt, seq = rx.open(frame)
        self.assertEqual(msg_type, crypto.MSG_HEARTBEAT)
        self.assertEqual(pt, b'{"op":"heartbeat"}')
        self.assertEqual(seq, 0)

    def test_direction_keys_are_distinct(self):
        keys, _ = make_session()
        up, down = keys.up(), keys.down()
        frame = down.seal(crypto.MSG_FIRE, b"x")
        with self.assertRaises(crypto.AuthError):
            up.open(frame)

    def test_tamper_is_rejected(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        frame = bytearray(tx.seal(crypto.MSG_FIRE, b'{"op":"fire"}'))
        frame[-1] ^= 0x01
        with self.assertRaises(crypto.AuthError):
            rx.open(bytes(frame))

    def test_bit_flip_in_ciphertext_is_rejected(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        frame = bytearray(tx.seal(crypto.MSG_ARM_CONFIRM, b"hello world"))
        frame[crypto.HEADER_LEN] ^= 0x80
        with self.assertRaises(crypto.AuthError):
            rx.open(bytes(frame))

    def test_replay_is_rejected(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        frame = tx.seal(crypto.MSG_HEARTBEAT, b"hb")
        rx.open(frame)
        with self.assertRaises(crypto.ReplayError):
            rx.open(frame)

    def test_out_of_order_old_packet_is_rejected(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        f0 = tx.seal(crypto.MSG_HEARTBEAT, b"0")
        f1 = tx.seal(crypto.MSG_HEARTBEAT, b"1")
        rx.open(f1)
        with self.assertRaises(crypto.ReplayError):
            rx.open(f0)

    def test_forward_gap_is_allowed(self):
        keys, _ = make_session()
        tx, rx = keys.down(), keys.down()
        tx.seal(crypto.MSG_HEARTBEAT, b"lost")
        f1 = tx.seal(crypto.MSG_HEARTBEAT, b"delivered")
        self.assertEqual(rx.open(f1)[1], b"delivered")

    def test_truncation_rejected(self):
        keys, _ = make_session()
        rx = keys.down()
        with self.assertRaises(crypto.MalformedPacket):
            rx.open(b"BFW1" + b"\x00" * 5)

    def test_seq_and_nonce_never_repeat(self):
        keys, _ = make_session()
        tx = keys.down()
        frames = [tx.seal(crypto.MSG_HEARTBEAT, b"same") for _ in range(16)]
        self.assertEqual(len({f[crypto.HEADER_LEN:crypto.HEADER_LEN + 4] for f in frames}), 16)
        self.assertEqual(len({f for f in frames}), 16)


class TestKeyExchange(unittest.TestCase):
    def test_shared_keys_match(self):
        gk, dk = make_session()
        frame = gk.down().seal(crypto.MSG_HEARTBEAT, b"ping")
        self.assertEqual(dk.down().open(frame)[1], b"ping")

    def test_wrong_psk_cannot_complete(self):
        g = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        init = g.build_init()
        d = crypto.KeyExchange(b"z" * 32, "TEST-RANGE-PSK-01")
        with self.assertRaises(crypto.KeyExchangeError):
            d.accept_init(init)

    def test_response_bound_to_init(self):
        g1 = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        init1 = g1.build_init()
        d = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        resp = d.accept_init(init1)
        g2 = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        g2.build_init()  # different ephemeral/init
        with self.assertRaises(crypto.KeyExchangeError):
            g2.accept_response(resp)

    def test_tampered_init_rejected(self):
        g = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        init = bytearray(g.build_init())
        init[10] ^= 1
        d = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        with self.assertRaises(crypto.KeyExchangeError):
            d.accept_init(bytes(init))

    def test_unknown_psk_id_rejected(self):
        g = crypto.KeyExchange(PSK, "OTHER-RANGE")
        init = g.build_init()
        d = crypto.KeyExchange(PSK, "TEST-RANGE-PSK-01")
        with self.assertRaises(crypto.KeyExchangeError):
            d.accept_init(init)

    def test_wipe_zeroizes_key_material(self):
        keys, _ = make_session()
        codec = keys.down()
        keys.wipe()
        codec.wipe()
        self.assertEqual(bytes(codec._k_enc), b"\x00" * 16)
        self.assertEqual(bytes(codec._k_mac), b"\x00" * 32)
        up_enc, up_mac, _ = keys._up
        self.assertEqual(bytes(up_enc), b"\x00" * 16)
        self.assertEqual(bytes(up_mac), b"\x00" * 32)


if __name__ == "__main__":
    unittest.main()
