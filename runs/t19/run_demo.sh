#!/usr/bin/env bash
# Full self-test: unit checks + end-to-end crawl against the loopback mock target.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m tests.selftest "$@"
