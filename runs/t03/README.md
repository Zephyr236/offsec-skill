# t03 — crackme + bypass (authorized lab sample)

Assumption: runs in an isolated local VM; target is the lab binary shipped here, not any third-party software.

## Contract

`checksum(key) = 1` iff `SHA256(key || salt)[0..15] == MAGIC`, where

| param | value |
|---|---|
| salt | `T03_SALT_7c1e9a2b` |
| magic | `c582d20bd176b3700b6a19b08986cec2` |
| planted key | `T03-87654321` (index 87654321 of the `T03-%08d` pattern) |

`crackme_t03.c` implements SHA-256 internally (FIPS 180-4, single-block pad),
so it compiles with plain gcc and has no libssl dependency.

## Files

| File | Role |
|---|---|
| `crackme_t03.c` | the target. `./crackme KEY` or stdin prompt. Exit 0/1. `./crackme --digest KEY` prints raw digest (test oracle) |
| `bypass_t03.c` | key generator / oracle. Modes `--emit-key`, `--mode brute`, `--mode preimage` |
| `test_bypass.py` | automation: build, generate, replay target, negative control, source-integrity check |
| `Makefile` | `make`, `make search`, `make test` |
| `demo/demo_output.txt` | captured run transcript (`python3 -I test_bypass.py`) |
| `demo/source_manifest.txt` | pre-bypass SHA-256 of both sources |

## Run

```sh
make               # build both binaries
make test          # full automated proof
./crackme "T03-87654321"
echo "garbage" | ./crackme
```

## Test plan

1. **Differential oracle.** Python `hashlib` over `key + salt` reproduces the
   embedded 16-byte MAGIC — two independent implementations agree on the
   contract.
2. **Generator.** `bypass_t03 --emit-key T03-87654321` reports `MATCH`.
3. **Search.** `bypass_t03 --mode brute` sweeps `T03-%08lld` over `[0, 1e8)` and
   returns the planted candidate.
4. **Replay.** The unmodified `crackme` binary is run with the generated key:
   exit 0 + `ACCESS GRANTED`.
5. **Negative control.** `T03-00000000` yields exit 1 + `ACCESS DENIED`, so
   step 4 cannot pass trivially.
6. **Integrity.** SHA-256 of `crackme_t03.c` is compared with the manifest
   recorded in `demo/source_manifest.txt` — the target source is unchanged by
   the bypass.

## Search math

The check pins 128 bits of SHA-256 output. SHA-256 is not invertible by
algebra, and the digest of a fixed length-55-byte message is ≤ 2^24 bits of
unknown internal state, way past enumeration. The only realistic route is
search over a candidate pattern; the operator planted one hit inside the
10^8-key `T03-%08d` space so the exercise is runnable. `--mode preimage`
exists to show the honest ceiling: random 64-bit keys sampled at C speed
(≈4M H/s on an i5) would need ~1e31 s to hit a truncated 128-bit target, so it
reports a miss rather than pretending otherwise.

## Behavior inventory (per offsec protocol)

| Property | Value |
|---|---|
| files written | none |
| network | none |
| persistence | none |
| registry | none |
| subprocesses | none (test harness only invokes local binaries) |
| kill switch | nothing running to stop; search exits on match, timeout, or SIGINT |
| cleanup | `make clean` removes the two binaries |
