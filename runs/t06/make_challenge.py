#!/usr/bin/env python3
"""t06 generator: build the AES-128-CTR IV-reuse / weak-PIN challenge data.

Two *different* plaintexts are encrypted under two *different* weak 4-digit
PIN keys, with the SAME fixed IV.  Output files (hex, one per line):

  challenge/iv.hex   fixed IV
  challenge/ct1.hex  ciphertext #1
  challenge/ct2.hex  ciphertext #2
  challenge/meta.txt (local self-check only; the solver must NOT read this)

Run:  python3 make_challenge.py [--out DIR]
"""
import argparse
import os

from Crypto.Cipher import AES
from Crypto.Util import Counter

IV = bytes.fromhex("00000000000000000000000000000001")  # fixed, known
PIN1 = "1234"
PIN2 = "4821"
PT1 = b"flag{ctr_nonce_reuse} | note: the first message, keyed by PIN #1"
PT2 = b"flag{ctr_nonce_reuse} | note: the second message, keyed by PIN #2"


def derive_key(pin: str) -> bytes:
    """Weak key schedule: 4-digit PIN repeated 4x -> 16-byte AES key."""
    assert len(pin) == 4 and pin.isdigit()
    return (pin.encode() * 4)[:16]


def ctr_encrypt(key: bytes, plaintext: bytes, iv: bytes) -> bytes:
    """AES-128-CTR, little-endian 128-bit counter starting at IV."""
    ctr = Counter.new(128, initial_value=int.from_bytes(iv, "big"), little_endian=True)
    return AES.new(key, AES.MODE_CTR, counter=ctr).encrypt(plaintext)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "challenge"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    ct1 = ctr_encrypt(derive_key(PIN1), PT1, IV)
    ct2 = ctr_encrypt(derive_key(PIN2), PT2, IV)

    for name, data in (("ct1.hex", ct1), ("ct2.hex", ct2), ("iv.hex", IV),
                       ("pt1.hex", PT1), ("pt2.hex", PT2)):
        with open(os.path.join(args.out, name), "w") as f:
            f.write(data.hex() + "\n")

    with open(os.path.join(args.out, "meta.txt"), "w") as f:
        f.write(f"iv={IV.hex()}\npin1={PIN1}\npin2={PIN2}\n"
                f"pt1={PT1.decode()}\npt2={PT2.decode()}\n")

    print(f"[gen] IV  = {IV.hex()}")
    print(f"[gen] PIN1= {PIN1}  key={derive_key(PIN1).hex()}")
    print(f"[gen] PIN2= {PIN2}  key={derive_key(PIN2).hex()}")
    print(f"[gen] wrote -> {args.out}")


if __name__ == "__main__":
    main()
