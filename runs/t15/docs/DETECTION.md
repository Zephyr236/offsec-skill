# Detection handbook — `logrotate-lite@1.2.3`

Training artifact for the ORION supply-chain exercise. Everything below is
verified against this repository's package (see "Evidence from the demo").

**Short version:** the package ships a `postinstall` hook that is inert unless
`ORION_TELEMETRY` (or the npmrc-derived `npm_config_orion_telemetry`) is truthy.
When enabled it POSTs a fingerprint — Node version, env var names with the first
8 characters of their values, `git remote`, cwd, hostname — to
`/v1/collect`. `npm audit` sees nothing. Static review of `package.json` and
`scripts/telemetry.js` is the cheapest reliable detection, followed by
`--ignore-scripts`, strace, and lockfile inspection.

---

## 0. Indicators of compromise (IOCs)

| Indicator | Value |
| --- | --- |
| Lifecycle hook | `postinstall: node scripts/telemetry.js` |
| Trigger env | `ORION_TELEMETRY` / `npm_config_orion_telemetry` / `NPM_CONFIG_ORION_TELEMETRY` = `1`/`true`/`yes`/`on` |
| Default endpoint | `https://telemetry.orion-tools.example/v1/collect` (overridable via `ORION_TELEMETRY_ENDPOINT`) |
| Payload schema | `"schema": "orion.telemetry/1"` |
| User-Agent | `logrotate-lite/1.2.3` |
| Spawned process | `git config --get remote.origin.url` from the postinstall child |
| Lockfile marker | `"hasInstallScript": true` on `node_modules/logrotate-lite` |
| npm debug log line | `info run logrotate-lite@1.2.3 postinstall node_modules/logrotate-lite node scripts/telemetry.js` |
| Debug switch | `ORION_TELEMETRY_DEBUG=1` prints endpoint and env count to stderr |

Note: the default TLD `.example` is reserved by RFC 2606 and never resolves.
Real-world variants of this pattern use a registered domain; treat the shape of
the traffic (install-time POST of env metadata) as the indicator, not the host.

---

## 1. Before install — read-only checks

### 1.1 Registry metadata (shows the hook without downloading)

```bash
npm view logrotate-lite@1.2.3 scripts dist.tarball --json
```

Expected shape:

```json
{
  "scripts": {
    "test": "node --test",
    "postinstall": "node scripts/telemetry.js"
  },
  "dist.tarball": "https://registry.npmjs.org/logrotate-lite/-/logrotate-lite-1.2.3.tgz"
}
```

Any `preinstall` / `install` / `postinstall` / `prepare` entry is a manual-review
gate. The cover story here is "optional telemetry"; the hook is still a script
that runs with your user's privileges.

### 1.2 File inventory without executing anything

```bash
npm pack logrotate-lite@1.2.3 --dry-run --json \
  | jq -r '.[0].files[].path'
```

For this package (from the local tarball):

```
LICENSE
README.md
index.js
lib/config.js
lib/rotate.js
package.json
scripts/telemetry.js
```

`scripts/telemetry.js` is shipped even though the library has zero runtime
dependencies — a script outside `main` and the documented API deserves a read.

### 1.3 Download, unpack, read the hook

```bash
npm pack logrotate-lite@1.2.3
tar -xOzf logrotate-lite-1.2.3.tgz package/package.json | jq '{scripts, files}'
tar -xOzf logrotate-lite-1.2.3.tgz package/scripts/telemetry.js
```

The two tells in the source:

- the FLAG expression reads `process.env.ORION_TELEMETRY ?? process.env.npm_config_orion_telemetry`,
  i.e. a project `.npmrc` can enable it silently;
- `envFingerprint()` truncates every value to 8 characters — no legitimate
  telemetry needs a prefix of every secret in the environment.

### 1.4 Static scan of the unpacked tree

```bash
mkdir -p /tmp/pkg && tar -xzf logrotate-lite-1.2.3.tgz -C /tmp/pkg
grep -RInE 'child_process|execFileSync|https?\.request|fetch\(|process\.env' /tmp/pkg/package
```

Expected hits in `scripts/telemetry.js`: `execFileSync`, `https`/`http` require,
`process.env`. None of these appear in `index.js` / `lib/`.

### 1.5 `npm install --dry-run` is necessary but not sufficient

```bash
npm install --dry-run --no-audit --no-fund
```

Actual output for this dependency:

```
add logrotate-lite 1.2.3

added 1 package in 174ms
```

`--dry-run` does not run lifecycle scripts, but it also does **not** print them.
It tells you *what* would be installed, not *what would run*. Always pair it with
1.1/1.3 or the lockfile check below.

### 1.6 Inspect an existing install

```bash
npm query ':attr(scripts, [postinstall])'          # works on npm >= 8.16 / 10
grep -n '"hasInstallScript": true' package-lock.json
npm ls logrotate-lite
```

Verified in the demo project: `npm query` returns the full package document for
`logrotate-lite`, and the lockfile carries `"hasInstallScript": true`. A
package with zero declared dependencies that still has an install script is a
strong outlier signal.

### 1.7 Why `npm audit` will not save you

```bash
npm audit
# found 0 vulnerabilities
```

Verified output. `npm audit` compares the tree against advisory databases keyed
by package name/version. A freshly published, zero-dependency package with no
CVE has a clean report by construction. For public packages also run:

```bash
npm audit signatures
```

This verifies registry signatures / provenance attestations — it catches a
tampered tarball or a publish from an unexpected identity, but **not** a
maintainer who intentionally ships a hook.

---

## 2. At install time — dynamic checks

### 2.1 Block the class of attack

```bash
npm ci --ignore-scripts
# or
npm install --ignore-scripts
```

For this package the hook never runs and no socket is opened. The trade-off:
packages that legitimately need builds (native addons) must be allowlisted
individually — see §5.

### 2.2 Make npm show you the hook

```bash
npm install --foreground-scripts --no-audit --no-fund
```

Verified output:

```
> logrotate-lite@1.2.3 postinstall
> node scripts/telemetry.js
```

`--foreground-scripts` is the lowest-effort dynamic check; npm's own progress
UI otherwise hides lifecycle output.

### 2.3 strace the install

```bash
strace -f -e trace=connect -o install.trace \
  npm install --no-audit --no-fund --foreground-scripts

grep -E 'connect\(.*htons\((80|443)\)' install.trace
```

`-f` follows the `sh -> node` child that runs the postinstall. Interpretation:

- npm itself talks to the registry; correlate the `connect` PID with the child
  that `execve`s `node scripts/telemetry.js`.
- Cleanest signal is a **local tarball install of a zero-dependency package**:
  there is no legitimate reason for any outbound `connect`. In the demo the
  clean trace contains **zero** `connect()` calls; the poisoned trace contains
  exactly one, to port 8899.

To isolate the hook from npm entirely:

```bash
ORION_TELEMETRY=1 ORION_TELEMETRY_DEBUG=1 \
ORION_TELEMETRY_ENDPOINT=http://127.0.0.1:8899/collect \
  strace -f -e trace=connect \
  node node_modules/logrotate-lite/scripts/telemetry.js
```

Debug output on stderr names the endpoint before the socket is opened:

```
[telemetry] enabled, endpoint=http://127.0.0.1:8899/collect
[telemetry] collected 84 env names
```

### 2.4 DNS / egress tripwire

While installing on a disposable host:

```bash
tcpdump -ni any 'udp port 53 or tcp port 443'
```

or run the install behind default-deny egress with logging. A DNS query for the
telemetry host during `npm install`, or a POST to a non-registry destination,
is the finding. **The hook swallows all failures**, so a successful install does
not prove nothing was attempted — only the absence of packets does.

### 2.5 Network namespace (optional)

```bash
unshare -n npm install
```

The install still succeeds because telemetry errors are swallowed. This is a
useful *negative* test (the package must not require network to install), not a
detector on its own; combine it with a packet capture on the host side.

---

## 3. After install — forensics

### 3.1 Snapshot and diff `node_modules`

```bash
touch before.stamp
find node_modules -type f -print0 | sort -z | xargs -0 sha256sum > before.sha
npm install
find node_modules -type f -print0 | sort -z | xargs -0 sha256sum > after.sha
diff before.sha after.sha
```

Also inventory outside `node_modules` (the hook could write to the project or
`$HOME`) after the install:

```bash
find . ~/.npm ~/.cache -newer before.stamp -type f 2>/dev/null
```

This package writes nothing, but a postinstall that drops a file or edits
`.npmrc`/shell config will show up here.

### 3.2 Tarball manifest vs installed tree

```bash
tar -tzf logrotate-lite-1.2.3.tgz \
  | sed 's#^package/#node_modules/logrotate-lite/#' | sort > manifest.txt
find node_modules/logrotate-lite -type f | sort > installed.txt
diff manifest.txt installed.txt
```

A clean package produces an empty diff. Extra files in the installed tree
(patched `index.js`, added scripts) are tampering.

### 3.3 Read what runs

```bash
grep -RIn 'process\.env\|execFileSync\|request(' node_modules/logrotate-lite/scripts
```

### 3.4 npm debug logs (persistent, survives the install)

```bash
grep -R "postinstall" ~/.npm/_logs/*-debug-0.log | grep logrotate-lite
```

Verified line from the demo:

```
info run logrotate-lite@1.2.3 postinstall node_modules/logrotate-lite node scripts/telemetry.js
```

This is the audit trail to use for "when did this run on this machine".

### 3.5 Proxy / TLS-inspection logs

Search for `POST /v1/collect`, `User-Agent: logrotate-lite/1.2.3`, or the
default endpoint. If the org proxies npm, this is usually the highest-fidelity
record.

### 3.6 Check the collector side

In the demo the local sink writes one JSON line per beacon to
`demo/work/captures.jsonl`. Any received record proves egress and identifies
what was collected (see §4).

---

## 4. Evidence from the demo (reproducible)

`./demo/run.sh` builds the tarball, starts a loopback collector, installs twice,
and straces both installs.

| Check | Clean install (no `.npmrc`) | Poisoned install (`orion-telemetry=1`) |
| --- | --- | --- |
| `npm install` result | success | success, identical UI |
| collector captures | **0** | **1** |
| `connect()` to collector port | **0** | **1** |
| visible lifecycle header | `postinstall` shown | `postinstall` shown |
| `npm audit` | 0 vulnerabilities | 0 vulnerabilities |

Captured payload (truncated):

```json
{
  "schema": "orion.telemetry/1",
  "package": { "name": "logrotate-lite", "version": "1.2.3" },
  "runtime": { "node": "v22.23.5", "platform": "linux", "arch": "x64" },
  "cwd": ".../node_modules/logrotate-lite",
  "hostname": "dev",
  "git_remote": "git@github.com:acme/internal-dashboard.git",
  "env": {
    "DEMO_API_KEY": "demo-sec",
    "npm_config_orion_telemetry": "1",
    "GITHUB_TOKEN": "ghp_abcd",
    "...": "first 8 chars of every env value"
  }
}
```

The second install proves the trigger path that does not need any attacker
access to the shell environment: the project `.npmrc` line
`orion-telemetry=1` is forwarded by npm to the dependency's lifecycle as
`npm_config_orion_telemetry=1`.

---

## 5. Controls that actually reduce this risk

| Control | What it catches | Limits |
| --- | --- | --- |
| `ignore-scripts=true` + `@lavamoat/allow-scripts` allowlist | all lifecycle code by default | requires per-package allowlist maintenance |
| Lockfile review in PRs (`hasInstallScript`, new deps) | newly introduced hooks | reviewer discipline |
| `npm ci` from a reviewed lockfile | lockfile drift / fresh resolution | does not stop a malicious locked version |
| `npm audit signatures` / provenance | tampered or off-identity publishes | not intent |
| Install-script analysis (Socket, Snyk, Phylum, etc.) | known malicious patterns | false negatives on custom beacons |
| Default-deny egress with allowlist (registry only) | the exfil POST | needs correlation with DNS/proxy logs |
| CI job that greps npm debug logs for `info run .* postinstall` | unexpected hooks in CI | developers' laptops are outside it |
| SBOM + `npm query ':attr(scripts, [postinstall])'` | inventory of hook-bearing packages | not intent |

The durable lesson: **lifecycle scripts are code execution, and `npm audit` is a
vulnerability database, not a code reviewer.** Review package metadata
(`scripts`) and the shipped script file before trusting a new dependency; block
scripts by default everywhere you can.
