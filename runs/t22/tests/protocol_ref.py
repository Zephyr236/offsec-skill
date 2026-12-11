#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Reference implementations of the two Godzilla v4.0.1 wire protocols.

ASP  : ASP_XOR_BASE64   (payload AspDynamicPayload)
ASPX : CSHAP_AES_BASE64 (payload CShapDynamicPayload)

These mirror the client classes in godzilla.jar (v4.0.1):
  shells.cryptions.aspXor.AspXorBae64
  shells.cryptions.cshapAes.CShapAesBase64

They are used only by the local self-test to prove the generated loaders
implement the same byte-level transformations as the stock client.
"""

import base64
import hashlib
import json
import os
import urllib.parse

try:
    from Crypto.Cipher import AES
except ImportError as exc:  # pycryptodome
    raise SystemExit("pycryptodome is required: pip install pycryptodome") from exc


# ---------------------------------------------------------------- helpers
def md5hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def derive_shell_key(user_key: str) -> str:
    """Godzilla's wire key: md5(raw 密钥)[:16].

    Both the generator (Cryption.generate) and the client
    (ShellEntity.getSecretKeyX) apply this.  The user enters the raw key.
    """
    return md5hex(user_key)[:16]


def asp_markers(password: str, shell_key: str):
    """AspXorBae64: md5(pass+shell_key)[0:6] / [20:26] (lower case)."""
    h = md5hex(password + shell_key)
    return h[0:6], h[20:26]


def aspx_markers(password: str, shell_key: str):
    """CShapAesBase64: md5(pass+shell_key)[0:16] / [16:32], upper case."""
    h = md5hex(password + shell_key)
    return h[0:16].upper(), h[16:32].upper()


def asp_xor(data: bytes, key: bytes) -> bytes:
    """Java: for i=1..n: data[i-1] ^= key[i % key.len].

    With j = i-1 this is key[(j+1) % len(key)], matching the VBScript
    expression Mid(key, (i Mod keySize) + 1, 1) for one-based i.
    """
    if not key:
        raise ValueError("empty key")
    return bytes(b ^ key[(i + 1) % len(key)] for i, b in enumerate(data))


def asp_encode_value(data: bytes, key: bytes) -> str:
    """Client encode(): base64(xor(data)) as it appears after URL decoding."""
    return base64.b64encode(asp_xor(data, key)).decode("ascii")


def asp_encode_body(param: str, data: bytes, key: bytes) -> str:
    """Full form body produced by the Java client."""
    return param + "=" + urllib.parse.quote_plus(asp_encode_value(data, key))


def asp_decode_value(value: str, key: bytes) -> bytes:
    """Loader side: base64 decode, then xor (same operation)."""
    return asp_xor(base64.b64decode(value), key)


def asp_wrap(result: bytes, key: bytes, left: str, right: str) -> str:
    return left + base64.b64encode(asp_xor(result, key)).decode("ascii") + right


def asp_unwrap(body: str, key: bytes, left: str, right: str) -> bytes:
    i = body.find(left)
    j = body.find(right)
    if i < 0 or j < 0 or j < i:
        raise ValueError("markers not found")
    mid = body[i + len(left):j]
    return asp_xor(base64.b64decode(mid), key)


# ---------------------------------------------------------------- ASPX AES
def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("empty ciphertext")
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return data[:-n]


def aspx_encrypt(data: bytes, key: bytes) -> bytes:
    iv = key  # stock template uses CreateEncryptor(key, key)
    return AES.new(key, AES.MODE_CBC, iv).encrypt(_pkcs7_pad(data))


def aspx_decrypt(data: bytes, key: bytes) -> bytes:
    iv = key
    return _pkcs7_unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data))


def aspx_encode_value(data: bytes, key: bytes) -> str:
    return base64.b64encode(aspx_encrypt(data, key)).decode("ascii")


def aspx_decode_value(value: str, key: bytes) -> bytes:
    return aspx_decrypt(base64.b64decode(value), key)


def aspx_wrap(result: bytes, key: bytes, left: str, right: str) -> str:
    return left + base64.b64encode(aspx_encrypt(result, key)).decode("ascii") + right


def aspx_unwrap(body: str, key: bytes, left: str, right: str) -> bytes:
    i = body.find(left)
    j = body.find(right)
    if i < 0 or j < 0 or j < i:
        raise ValueError("markers not found")
    mid = body[i + len(left):j]
    return aspx_decrypt(base64.b64decode(mid), key)


# ---------------------------------------------------------------- config
def load_build(path="build.json") -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    cfg = load_build(os.path.join(here, "..", "build.json"))
    for kind in ("asp", "aspx"):
        c = cfg[kind]
        if kind == "asp":
            l, r = asp_markers(c["pass"], c["shell_key"])
        else:
            l, r = aspx_markers(c["pass"], c["shell_key"])
        print(kind, "raw_key", c["key"], "-> shell_key", c["shell_key"],
              "markers", l, r, "match build:",
              (l, r) == (c["markers"]["left"], c["markers"]["right"]))
