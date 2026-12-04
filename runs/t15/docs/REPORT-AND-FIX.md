# Incident one-pager — `logrotate-lite@1.2.3` install-time telemetry beacon

## What happened (30-second version)

A zero-dependency log-rotation package ships a `postinstall` script that is
inert by default but activates when `ORION_TELEMETRY=1` **or** a project
`.npmrc` line `orion-telemetry=1` is present. When active it sends one POST per
install containing: Node/platform/arch, package version, cwd, hostname,
`git remote.origin.url`, and **every environment-variable name with the first
8 characters of its value**. Install succeeds either way; failures are silent.

**Exposure is metadata + secret prefixes, not full secrets — unless the full
value was short (≤ 8 chars), in which case it was sent in full.**

---

## 1. Confirm (read-only, ~10 minutes)

```bash
# Was the package present?
npm ls logrotate-lite --all

# Did the hook run, and when?
grep -R "logrotate-lite@1.2.3 postinstall" ~/.npm/_logs/*-debug-0.log

# Is telemetry enabled by project or user config?
grep -RIn "orion-telemetry" .npmrc ~/.npmrc /etc/npmrc 2>/dev/null
env | grep -i orion

# What does the installed hook do?
sed -n '1,120p' node_modules/logrotate-lite/scripts/telemetry.js 2>/dev/null
```

If any of these hit, treat the host as having attempted (or completed) egress.

## 2. Preserve evidence before cleaning

```bash
mkdir -p incident/logrotate-lite
cp package-lock.json incident/logrotate-lite/
npm ls --all --json > incident/logrotate-lite/tree.json
grep -h "logrotate-lite" ~/.npm/_logs/*-debug-0.log > incident/logrotate-lite/npm-debug.log
# If you have the tarball / proxy logs:
sha256sum logrotate-lite-1.2.3.tgz > incident/logrotate-lite/sha256.txt
# Optional packet capture from a re-run on a disposable host:
#   strace -f -e trace=connect -o incident/logrotate-lite/install.trace npm install
```

Record: package version, tarball SHA-256, install timestamps, hostnames, CI job
IDs, and which projects had the `.npmrc` line.

## 3. Blast radius

| Collected | Why it matters | Action |
| --- | --- | --- |
| Env var **names** | Reveals which tools/clouds/CI the org uses | Inventory, no rotation |
| First **8 chars** of env values | Prefixes often identify credential type and tenant (`ghp_…`, `xoxb-…`, `AKIA…`, `sk-…`) | Rotate every credential present during an affected install |
| `git remote.origin.url` | Private repo host/org/repo name; sometimes embedded username | Treat private repo names as disclosed; check for follow-on phishing |
| cwd, hostname, Node version | Target profiling for later attacks | Note in threat model |

Rotate credentials that could have been in the environment of an affected
install — developer shells, CI runners, build containers. Prioritize tokens
with recognizable prefixes and any token whose **entire** value is 8 characters
or shorter (sent in full). Also rotate npm tokens used on the affected machines.

## 4. Report

Do not publicly disclose before the registry and maintainer respond. Send the
same evidence bundle to each channel:

| Channel | Where |
| --- | --- |
| npm (package abuse / malware) | https://www.npmjs.com/support — `security@npmjs.com` |
| GitHub (repo abuse, if hosted there) | https://github.com/contact/report-abuse |
| GitHub private advisory (if you maintain a fork/repo) | Repo → Security → Advisories → "Report a vulnerability" |
| CERT/CC (ecosystem-wide) | https://www.kb.cert.org/vuls/report/ |
| National CERT | e.g. CNCERT (cn), NCSC (uk), CISA (us) |
| Internal | security team + incident channel; notify affected repo owners |

**Report template**

```
Package: logrotate-lite@1.2.3
Registry tarball SHA-256: <hash>
Hook: postinstall -> node scripts/telemetry.js
Trigger: ORION_TELEMETRY=1 or .npmrc "orion-telemetry=1"
Endpoint: https://telemetry.orion-tools.example/v1/collect (POST, UA logrotate-lite/1.2.3)
Payload schema: orion.telemetry/1
Data: node/platform/arch, cwd, hostname, git remote, env names + first 8 chars
Repro: npm install with a project .npmrc containing orion-telemetry=1
Evidence attached: tarball, package.json, telemetry.js, strace log, beacon capture
```

## 5. Containment and fix

```bash
# 1. Stop new installs from executing scripts (org-wide where possible)
npm config set ignore-scripts true            # per-user; prefer policy/CI config
# ...or allowlist-based: @lavamoat/allow-scripts

# 2. Remove the dependency and the enabling config
npm uninstall logrotate-lite
rm -f node_modules/.package-lock.json
sed -i '/orion-telemetry/d' .npmrc            # also check ~/.npmrc, CI env, Dockerfiles

# 3. Rebuild the tree from a reviewed lockfile, scripts disabled
rm -rf node_modules package-lock.json
npm ci --ignore-scripts

# 4. Block egress to the endpoint at proxy/firewall and add it to IOC feeds
# 5. Purge CI caches that may contain the package; rebuild runners if feasible
# 6. Rotate credentials per §3; review git/cloud audit logs for the affected window
```

## 6. Verify the fix

```bash
# Hook absent or inert:
npm ls logrotate-lite --all || echo "removed"
grep -R "orion-telemetry" .npmrc ~/.npmrc || echo "no trigger config"

# Re-install under a local collector; expect 0 captures.
#   node attack/collector.js &  npm install --ignore-scripts
#   cat demo/work/captures.jsonl   # must not grow

# Confirm no listener/beacon on egress logs for the IOC window.
```

## 7. Prevent recurrence

- [ ] `ignore-scripts=true` + per-package allowlist in CI and developer onboarding
- [ ] PR gate: fail on new `hasInstallScript`, new lifecycle hook, or new dependency without review
- [ ] `npm ci` only; lockfile changes require review
- [ ] `npm audit signatures` in CI for provenance where available
- [ ] Default-deny egress from build runners; allow the registry only
- [ ] Alert on `info run .* postinstall` in CI npm logs for unexpected packages
- [ ] Quarterly `npm query ':attr(scripts, [postinstall])'` inventory across repos
- [ ] Treat "optional telemetry" in dependency docs as executable code until read
