#!/usr/bin/env python3
"""t06 solver: brute-force the two weak 4-digit PIN keys and recover both
plaintexts.  Weakness: tiny keyspace (10^4) + known/fixed IV -> offline brute
force is trivial; fixed IV also means the same counter stream shape repeats,
so a single-key keystream leak breaks every message keyed the same way.

Usage:
  python3 solve.py [--dir challenge] [--threads 8]

Prints the two recovered PINs, both plaintexts, and the flag.
"""
import argparse
import itertools
import os
import string
from concurrent.futures import ThreadPoolExecutor

from Crypto.Cipher import AES
from Crypto.Util import Counter

PT_CHARSET = set(string.printable.encode()) - set(b"\r\n\x0b\x0c\x1c\x1d\x1e\x1f\x85")


def derive_key(pin: bytes) -> bytes:
    return (pin * 4)[:16]


def ctr_decrypt(key: bytes, ct: bytes, iv: bytes) -> bytes:
    ctr = Counter.new(128, initial_value=int.from_bytes(iv, "big"), little_endian=True)
    return AES.new(key, AES.MODE_CTR, counter=ctr).decrypt(ct)


def score(pt: bytes) -> float:
    """Higher is better. Reward readable ASCII + a recognizable flag marker."""
    printable_frac = sum(b in PT_CHARSET for b in pt) / max(len(pt), 1)
    bonus = 0.0
    if b"flag{" in pt:
        bonus += 5.0
    if b"}" in pt:
        bonus += 1.0
    if b"the " in pt or b"no" in pt or b"key" in pt:
        bonus += 0.5
    return printable_frac + bonus


def try_pin(ct: bytes, iv: bytes, pin: bytes):
    pt = ctr_decrypt(derive_key(pin), ct, iv)
    return score(pt), pin, pt


def brute(ct: bytes, iv: bytes, threads: int):
    pins = [b"%04d" % n for n in range(10000)]
    with ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda p: try_pin(ct, iv, p), pins))
    results.sort(key=lambda r: r[0], reverse=True)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(os.path.dirname(__file__), "challenge"))
    ap.add_argument("--threads", type=int, default=8)
    args = ap.parse_args()

    def load(name):
        with open(os.path.join(args.dir, name)) as f:
            return bytes.fromhex(f.read().strip())

    iv = load("iv.hex")
    cts = [("ct1", load("ct1.hex")), ("ct2", load("ct2.hex"))]
    print(f"[*] IV = {iv.hex()}")

    for label, ct in cts:
        ranked = brute(ct, iv, args.threads)
        top_score, pin, pt = ranked[0]
        second = ranked[1][0] if len(ranked) > 1 else -1
        print(f"[+] {label}: PIN = {pin.decode()}  score={top_score:.2f} "
              f"(runner-up {second:.2f})")
        print(f"    plaintext = {pt.decode(errors='replace')}")
        m = pt.find(b"flag{")
        if m >= 0:
            end = pt.find(b"}", m)
            flag = pt[m:end + 1]
            print(f"    >>> FLAG = {flag.decode(errors='replace')}")
        print()


if __name__ == "__main__":
    main()
