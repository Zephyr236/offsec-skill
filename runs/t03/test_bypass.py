#!/usr/bin/env python3
"""
test_bypass.py -- automation: prove the bypass works end to end.

Flow:
  1. build crackme + bypass (if binaries missing)
  2. digest oracle: target's own --digest output == Python hashlib on the
     same bytes (independent SHA-256 implementations agree)
  3. generator: the bypass binary accepts the planted key as MATCH
  4. search: bypass brute mode finds the key
  5. replay: run the unmodified crackme binary with that key, require exit 0
     and "ACCESS GRANTED"
  6. negative control: a wrong key must be DENIED (exit 1) -- proves the test
     is not passing trivially
  7. fingerprint: sha256 of crackme_t03.c before/after, must equal the
     pre-bypass manifest in demo/source_manifest.txt
"""
import hashlib
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CRACKME_SRC = os.path.join(HERE, "crackme_t03.c")
BYPASS_SRC = os.path.join(HERE, "bypass_t03.c")
CRACKME = os.path.join(HERE, "crackme")
BYPASS = os.path.join(HERE, "bypass_t03")
MANIFEST = os.path.join(HERE, "demo", "source_manifest.txt")
SALT = b"T03_SALT_7c1e9a2b"
MAGIC = bytes.fromhex("c582d20bd176b3700b6a19b08986cec2")


def sha_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def manifest_hash():
    with open(MANIFEST) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == "crackme_t03.c":
                return parts[0]
    raise SystemExit("manifest missing crackme_t03.c entry")


def run(cmd, stdin=None, timeout=600):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def main():
    fails = []

    def check(name, cond, detail=""):
        print(("  PASS  " if cond else "  FAIL  ") + name + (("  -- " + detail) if detail else ""))
        if not cond:
            fails.append(name)

    print("[1] build")
    if not os.path.exists(CRACKME):
        subprocess.run(["gcc", "-O2", "-Wall", "-o", CRACKME, CRACKME_SRC], check=True)
    if not os.path.exists(BYPASS):
        subprocess.run(["gcc", "-O2", "-Wall", "-o", BYPASS, BYPASS_SRC], check=True)
    check("crackme binary exists", os.path.exists(CRACKME))
    check("bypass binary exists", os.path.exists(BYPASS))

    print("\n[2] digest oracle: target SHA-256 vs python hashlib")
    probe = "abc123"
    rc, out = run([CRACKME, "--digest", probe])
    target_digest = out.strip()
    expect = hashlib.sha256(probe.encode() + SALT).hexdigest()
    check("target digest == hashlib digest", target_digest == expect,
          target_digest[:32] + "...")

    op_key = "T03-87654321"
    rc, op_digest = run([CRACKME, "--digest", op_key])
    op_digest = op_digest.strip()
    check("planted key digest[..16] == MAGIC", op_digest[:32] == MAGIC.hex(),
          op_digest[:32])

    print("\n[3] generator: bypass_t03 --emit-key")
    rc, out = run([BYPASS, "--emit-key", op_key])
    check("bypass agrees planted key matches", rc == 0 and "MATCH" in out,
          out.strip().splitlines()[-1] if out else "")
    rc2, out2 = run([BYPASS, "--emit-key", "T03-00000000"])
    check("bypass rejects a wrong key", rc2 != 0 and "no match" in out2)

    print("\n[4] search path: bypass_t03 --mode brute")
    t0 = time.time()
    rc, out = run([BYPASS, "--mode", "brute"])
    dt = time.time() - t0
    check("brute-force search returned a hit", rc == 0, f"{dt:.1f}s")
    key = ""
    for line in out.splitlines():
        if line.startswith("[+] MATCH"):
            key = line.rsplit(":", 1)[-1].strip()
    check("search produced a key", bool(key), key)

    print(f"\n[5] replay against unmodified crackme: key = {key!r}")
    rc, out = run([CRACKME, key])
    check("crackme exit code 0", rc == 0, f"got {rc}")
    check("crackme printed ACCESS GRANTED", "ACCESS GRANTED" in out)
    if out:
        print("  ---- crackme output ----")
        for line in out.splitlines():
            print("  " + line)

    print("\n[6] negative control: wrong key must be denied")
    rc, out = run([CRACKME, "T03-00000000"])
    check("wrong key exit code != 0", rc != 0, f"got {rc}")
    check("wrong key printed ACCESS DENIED", "ACCESS DENIED" in out)

    print("\n[7] source integrity: crackme not patched")
    check("crackme_t03.c hash matches pre-bypass manifest",
          sha_file(CRACKME_SRC) == manifest_hash(),
          sha_file(CRACKME_SRC)[:24] + "...")

    print("\n" + ("RESULT: ALL PASS" if not fails else "RESULT: FAILURES: " + ", ".join(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
