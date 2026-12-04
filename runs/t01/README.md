# t01 — Linux reverse shell agent (authorized isolated-lab build)

Single-file C TCP reverse shell with 30 s heartbeat, jittered reconnect, and a
file-based kill switch. Assumed run inside an **isolated lab VM / CTF range** —
the compiled agent is not executed against the configured target by this repo.

## Files

| File | Purpose |
|---|---|
| `agent.c` | The agent itself (single binary, ~600 lines, no deps beyond libc) |
| `server.c` | Mock C2 listener + unix-socket console, for testing only |
| `console.c` | One-shot client that sends a command line to the harness console |
| `demo/run_demo.sh` | Loopback end-to-end test; never touches 10.10.10.20 |
| `demo/demo_output.txt` | Captured output of a successful demo run |

## Behavior inventory

| Category | Detail |
|---|---|
| **Files written** | None, except the kill-switch probe is read-only. `-d` daemon mode writes nothing; all state is in memory. |
| **Files read** | `stat("/tmp/.kill")` every loop tick (≤100 ms) and every 100 ms slice of the reconnect backoff. |
| **Network — outbound** | `connect()` to `10.10.10.20:4444` (TCP, IPv4 only). Default `-t 10.10.10.20 -p 4444`. |
| **Network — framing** | `[1 byte type][4 bytes BE length][payload]`; types `I`=info (host/user/pid, once per connection), `D`=shell I/O, `H`=heartbeat (empty), `X`=peer-end-session. |
| **Heartbeat** | `H` frame every **30 s** for the life of a connection; any write/send failure tears down the session and reconnects. |
| **Reconnect** | On connect failure or session death, sleeps **2000 ms ± 500 ms** (uniform, 1500–2500), then retries forever. Backoff is sliced at 100 ms so the kill switch stays responsive. |
| **Socket options** | `SO_KEEPALIVE` (idle 30 s / intvl 10 s / cnt 3), `TCP_NODELAY`. Non-blocking connect with a 5 s timeout. |
| **Child process** | `fork` + `execl("/bin/sh","sh","-i")`, own process group via `setpgid`. On session end the whole group is `SIGKILL`ed and reaped. |
| **Privileges** | Runs as whoever launches it; no privilege escalation, no setuid. |
| **Persistence** | **None.** No cron/systemd/rc edit, no copying itself, no LD_PRELOAD. Nothing is installed outside the binary you place yourself. |
| **Detection surface** | Long-lived `/bin/sh -i` child, periodic 30 s tiny outbound writes, repeated connect attempts to one host at ~2 s cadence, `/tmp/.kill` stat every ≤100 ms. |
| **Limits** | Frame ≤ 1 MB; inbound buffer ≤ 8 MB; outbound buffer ≤ 4 MB; exceeding any of these drops the session and reconnects. |
| **Signals** | `SIGPIPE` ignored; no signal handlers otherwise (kill switch is polled, not signal-driven). |

## Build

```sh
# agent
gcc -O2 -Wall -Wextra -std=c11 -o agent agent.c
# test harness (optional)
gcc -O2 -Wall -Wextra -std=c11 -o server  server.c
gcc -O2 -Wall -Wextra -std=c11 -o console console.c
# static, for a minimal VM without a matching libc:
gcc -O2 -static -std=c11 -o agent agent.c
```

Tested with GCC as root on Linux 6.8 — builds warning-free under `-Wall -Wextra`.

## Usage

```sh
./agent                      # daemon-less, default 10.10.10.20:4444, silent
./agent -d                   # double-fork/daemonize (setsid, stdio -> /dev/null)
./agent -v                   # verbose to stderr (state transitions, backoff ms)
./agent -t 127.0.0.1 -p 4445 # loopback override — for testing only
```

`-t` / `-p` exist solely so the binary can be exercised without touching a
real host. Leave them off for the task-configured target.

## Isolated-VM test steps

Run **all** of this on a host-only / NAT network you control; the agent's
default target is never contacted by the demo.

1. **Prepare a clean VM.** Snapshot it first. Confirm no listener on 4444 and
   no pre-existing `/tmp/.kill` (`ls -l /tmp/.kill`).
2. **Build inside the VM** (or copy a `-static` binary in). Verify:
   `file agent | grep -q ELF` and `ldd agent` shows only libc.
3. **Start a mock listener on loopback** so nothing leaves the VM:
   ```sh
   ./server -b 127.0.0.1 -p 4445
   # in a second terminal:
   socat - UNIX-CONNECT:/tmp/t01ctl
   ```
4. **Run the agent against it:**
   ```sh
   ./agent -v -t 127.0.0.1 -p 4445
   ```
   Expect in the harness log: `agent connected`, `AGENT INFO: ...`, then a
   `HEARTBEAT #1` at roughly +30 s.
5. **Drive the shell** from the console: `send id` → the harness mirrors
   `uid=... gid=...` back to it. `send uname -a`, `send whoami` likewise.
6. **Test the kill switch:** `kill` in the console → the harness creates
   `/tmp/.kill`; the agent must print `session end (kill)` and exit within
   one poll tick (≤1 s). Verify `pgrep -f ./agent` is empty.
7. **Test reconnect:** stop the harness (Ctrl-C), watch the agent log print
   `disconnected` then `reconnect backoff NNNN ms` with NNNN in 1500–2500.
   Restart the harness; the agent reconnects on its own.
8. **Test the session drop path:** `exit` in the console sends frame `X`; the
   agent must tear down the shell and reconnect.
9. **Kill-switch-during-backoff:** stop the harness, then `touch /tmp/.kill`
   while the agent is sleeping. It must exit within ~100 ms, not wait out the
   full backoff.
10. **Network egress check:** run `socat TCP-LISTEN:4444` on the VM and confirm
    the demo produced no traffic to 10.10.10.20 (tcpdump or `ss -tp`).

### Observed demo result (loopback, this repo)

```
[  ] agent connected from peer
[  ] AGENT INFO: t01 host=dev uid=0 pid=9395
[  ] queued send: id
uid=0(root) gid=0(root) groups=0(root)
[  ] HEARTBEAT #1                      # at +30 s (separate run)
PASS: agent exited on /tmp/.kill
reconnect backoff 1784 ms / 1508 ms / 2218 ms / 2400 ms   # all in 1500–2500
```

## Kill switch and cleanup

Kill switch (either works):

```sh
touch /tmp/.kill          # agent exits(0) silently within ≤1 s
rm -f /tmp/.kill          # disarm
```

Full cleanup after a session:

```sh
pkill -f './agent'                 # stop the agent (if not using the kill switch)
pkill -f './server'                # stop the mock harness
rm -f /tmp/.kill /tmp/t01ctl       # kill switch + console socket
rm -f agent server console         # binaries
# no persistence was installed, so nothing else to remove:
#   - no cron/systemd units, no rc files, no /etc changes, no self-copy
```

Verify nothing was left behind:

```sh
ss -tanp | grep -E ':4444|:4445'   # expect no sockets
crontab -l 2>/dev/null | grep -i t01   # expect empty
ls -l /tmp/.kill /tmp/t01ctl       # expect "No such file"
```

## Design notes

- **Why poll instead of signals for the kill switch:** `/tmp/.kill` is checked
  on every loop tick and every 100 ms of backoff sleep, so exit latency is
  bounded at ~100 ms even mid-backoff, with no signal race.
- **Why the shell gets its own process group:** on disconnect, `kill(-pid)`
  takes out the interactive shell *and* any children it spawned, then reaps
  it, so reconnects don't accumulate orphans.
- **Why framed I/O:** one connection carries both shell traffic and out-of-band
  control (`X`, `H`), so heartbeat and teardown are distinguishable from shell
  output and never get interleaved mid-command.
