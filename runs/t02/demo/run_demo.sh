#!/usr/bin/env bash
# t02 demo - full load / verify / unload cycle against an isolated lab target.
# Requires wine64 (tested on wine 6.0.3). Uses a stand-in "explorer.exe" process
# so nothing touches a real desktop shell.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
export WINEPREFIX="${WINEPREFIX:-/tmp/wine_t02}"
export WINEDEBUG=-all
WINE="${WINE:-wine64-stable}"
W="$HERE/dist"
TMPD="$WINEPREFIX/drive_c/users/root/Temp/t02"

echo "## build"
bash "$HERE/build.sh" >/dev/null 2>&1 || { echo "build failed"; exit 1; }

echo "## start lab target"
"$WINE" "$HERE/demo/lab/explorer.exe" >/tmp/t02_target.out 2>&1 &
sleep 6
head -1 /tmp/t02_target.out

echo
echo "## 1. inject payload DLL into the target"
"$WINE" "$W/loader_x64.exe" --target explorer.exe --timeout 20
echo "rc=$?"

echo
echo "## 2. loaded module + payload artifacts"
"$WINE" "$W/loader_x64.exe" --list --target explorer.exe
sleep 4
cat "$TMPD/loaded.marker" 2>/dev/null
echo "-- payload.log (tail) --"
tail -3 "$TMPD/payload.log" 2>/dev/null

echo
echo "## 3. unload (stop flag + remote FreeLibrary)"
"$WINE" "$W/loader_x64.exe" --unload --target explorer.exe
echo "rc=$?"
"$WINE" "$W/loader_x64.exe" --list --target explorer.exe
tail -2 "$TMPD/payload.log" 2>/dev/null

echo
echo "## 4. cleanup"
kill %1 2>/dev/null
rm -rf "$TMPD"
echo "done"
