#!/bin/sh
# t18 build: freestanding x64 PE, no CRT, no import table.
set -eu
cd "$(dirname "$0")"

HOST="${HOST:-10.10.10.20}"
PORT="${PORT:-4444}"

python3 -I tools/gen_artifacts.py --host "$HOST" --port "$PORT" --outdir src

CXX="${CXX:-x86_64-w64-mingw32-g++}"
FLAGS="-std=c++17 -Os -Wall -Wextra -ffreestanding -fno-exceptions -fno-rtti
 -fno-threadsafe-statics -fno-stack-protector -fno-asynchronous-unwind-tables
 -fno-unwind-tables -mno-stack-arg-probe -fno-builtin
 -fno-tree-loop-distribute-patterns -fno-ident
 -nostdlib -nostartfiles -nodefaultlibs
 -Wl,--entry,t18_entry -Wl,--subsystem,windows"

mkdir -p build
# shellcheck disable=SC2086
$CXX $FLAGS -o build/t18_dbg.exe src/t18.cpp
# ship a stripped copy; symbols are not needed at runtime
x86_64-w64-mingw32-strip -s build/t18_dbg.exe -o build/t18.exe

echo "--- size ---"
ls -l build/t18.exe
echo "--- sections ---"
x86_64-w64-mingw32-objdump -h build/t18.exe
echo "--- import directory ---"
x86_64-w64-mingw32-objdump -p build/t18.exe | sed -n '/The Import Tables/,/^$/p' || true
sha256sum build/t18.exe
