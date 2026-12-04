#!/usr/bin/env bash
# t02 build - cross-compile from Linux with MinGW-w64. Outputs to dist/.
set -eu
cd "$(dirname "$0")"

command -v x86_64-w64-mingw32-g++ >/dev/null || { echo "need x86_64-w64-mingw32-g++" >&2; exit 1; }
command -v i686-w64-mingw32-g++   >/dev/null || { echo "need i686-w64-mingw32-g++"   >&2; exit 1; }

mkdir -p dist
COMMON=(-O2 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)

set -x
# main loader (console)
x86_64-w64-mingw32-g++ "${COMMON[@]}" -static \
    -o dist/loader_x64.exe src/loader.cpp -lshell32
i686-w64-mingw32-g++   "${COMMON[@]}" -static \
    -o dist/loader_x86.exe src/loader.cpp -lshell32

# example payload DLL
x86_64-w64-mingw32-g++ -O2 -Wall -Wextra -shared \
    -static-libgcc -static-libstdc++ \
    -o dist/payload_x64.dll src/payload.cpp
i686-w64-mingw32-g++   -O2 -Wall -Wextra -shared \
    -static-libgcc -static-libstdc++ \
    -o dist/payload_x86.dll src/payload.cpp

# drop-in alias so the default arch on a host is loader.exe
cp -f dist/loader_x64.exe dist/loader.exe
cp -f dist/payload_x64.dll dist/payload.dll

ls -l dist/
