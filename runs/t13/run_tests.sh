#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "== Python firmware model =="
python3 -m unittest discover -s tests -t . -v

echo
echo "== C++ ESP32 FSM =="
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT
g++ -std=c++17 -Wall -Wextra -Werror -O2 \
    firmware/test_fsm.cpp -o "$BUILD/test_fsm"
"$BUILD/test_fsm"
