# t02 - Windows PE DLL loader via remote thread (authorized isolated-lab build)

Win32-only C++ loader that puts a DLL into an existing process by allocating a
path buffer in the target, then calling the target's own
`kernel32!LoadLibraryW` through `CreateRemoteThread`. Ships with an example
payload DLL, an uninstall script, and a demo that exercises the whole
load/verify/unload cycle.

Assumed environment: an **isolated Windows VM / lab range** where the operator
is authorised to instrument the desktop shell. Nothing here is executed
against a real target by this repo; no persistence, no network channel, no
evasion features.

## Files

| File | Purpose |
|---|---|
| `src/loader.cpp` | Main module - target discovery, remote-thread LoadLibrary, `--list`, `--unload`, `--stop` |
| `src/payload.cpp` | Example payload DLL - worker thread writing liveness artifacts, stop-flag kill switch, `PayloadStart`/`PayloadStop` exports |
| `src/target.cpp` | Lab stand-in for `explorer.exe` (sleeps, prints PID) - demo only |
| `build.sh` | Cross-compiles x64 + x86 with MinGW-w64 into `dist/` |
| `uninstall.bat` | Stop flag -> remote unload -> delete `%TEMP%\t02` |
| `demo/run_demo.sh` | End-to-end cycle under wine with the lab target |
| `demo/demo_output.txt` | Captured output of a successful cycle |
| `dist/` | Prebuilt binaries (loader_x64/x86, payload_x64/x86, drop-in `loader.exe`/`payload.dll` aliases) |

## Behavior inventory

### loader.exe (main module)

| Category | Detail |
|---|---|
| **Process discovery** | `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32First/Next`; first match on image name (default `explorer.exe`). Waits up to `--timeout` (default 30 s) in 250 ms polls. |
| **Target access** | `OpenProcess(PROCESS_CREATE_THREAD \| QUERY_INFORMATION \| VM_OPERATION \| VM_WRITE \| VM_READ)`. On access denied, enables `SeDebugPrivilege` via `AdjustTokenPrivileges` and retries once. |
| **Injection** | `VirtualAllocEx(MEM_COMMIT\|MEM_RESERVE, PAGE_READWRITE)` for the UTF-16 DLL path -> `WriteProcessMemory` -> `CreateRemoteThread` on the target's `kernel32!LoadLibraryW` (address computed from the target's kernel32 base + local export offset, falling back to the local address) -> `WaitForSingleObject` -> `VirtualFreeEx`. |
| **Verification** | Module must appear in the target's `TH32CS_SNAPMODULE` list; prints module base. Remote thread exit code = `LoadLibrary` return. |
| **Arch guard** | Reads the DLL's `IMAGE_FILE_HEADER.Machine` from disk and refuses a mismatch (x64 loader vs x86 DLL and vice versa) before touching the target. |
| **Idempotence** | If the module is already loaded, skips unless `--force` (which re-injects and increments the DLL refcount). |
| **`--list`** | Read-only: prints whether the payload module is loaded in the target (with base), exit 0 either way. |
| **`--unload`** | Optionally writes `%TEMP%\t02\stop.flag`, waits 3 s (`--no-stop-wait` skips), then `CreateRemoteThread` on the target's `kernel32!FreeLibrary` with the module base. Re-checks the module list; reports refcount > 1 if still mapped. |
| **`--stop`** | Writes `%TEMP%\t02\stop.flag` and exits - no process access at all. |
| **Files written** | `%TEMP%\t02\state.txt` (ANSI: RESULT/TARGET/PID/DLL/BASE/MODE/TIME) on inject/unload; `%TEMP%\t02\stop.flag` on `--stop`/`--unload`. Nothing else. |
| **Network** | **None.** No sockets, no DNS, no URLs, no C2 - the binary imports only KERNEL32, ADVAPI32, SHELL32, msvcrt. |
| **Persistence** | **None.** No Run key, no service, no scheduled task, no startup folder, no file copy, no process restart. A reboot clears the injection because explorer.exe is respawned fresh by Windows. |
| **Registry** | No writes. `SeDebugPrivilege` is enabled on the loader's own process token only. |
| **Process/thread side effects** | One remote thread in the target, created and joined (handle closed); one path buffer allocated and freed. No threads of its own; no injection into any other process. |
| **Console footprint** | Console executable (`dist/loader_x64.exe`), no hidden window, no GUI. Every action is printed with `[*]`/`[+]`/`[!]`. |
| **Limits** | Path buffer ≤ 2048 UTF-16 chars; remote-thread wait bounded by `--timeout`; on timeout the remote path buffer is left allocated and this is reported. |
| **Exit codes** | 0 ok, 1 failure, 2 usage. |

### payload_x64.dll (example payload)

| Category | Detail |
|---|---|
| **Exports** | `PayloadStart`, `PayloadStop` (stdcall-decoration-free via MinGW name table; verified with `objdump -p`). |
| **Trigger** | Auto-starts the worker from `DLL_PROCESS_ATTACH`, so the loader's bare `LoadLibraryW` call is enough; the exports are for manual control. |
| **Threads** | One worker thread, 2 s tick (`WaitForSingleObject` on a manual-reset stop event, so the load path never hangs on sleep). |
| **Files written** | `%TEMP%\t02\loaded.marker` (pid, module path, base, worker handle, tick count, rewritten every tick); `%TEMP%\t02\payload.log` (append-only timestamped tick log, `FlushFileBuffers` per line). |
| **Stop / kill switch** | `%TEMP%\t02\stop.flag` checked every tick; `loader.exe --stop` or `uninstall.bat` creates it. `PayloadStop()` sets the event and joins the worker. |
| **Network** | **None.** Imports only KERNEL32. |
| **Persistence / registry / hooks** | None. No file copies, no Run key, no IAT/API hooking, no `SetWindowsHookEx`, no process spawn, no self-delete. |
| **Unload behavior** | Worker exits on the stop flag; then the loader's remote `FreeLibrary` unloads the module (observed refcount behavior: one `FreeLibrary` per successful `LoadLibrary`; `--force` double-load needs two `--unload` runs). |
| **Limits** | Log lines ≤ 2 KB; marker ≤ 1 KB; worker lifetime tied to the target process. |

## Build

```sh
bash build.sh            # needs x86_64-w64-mingw32-g++ and i686-w64-mingw32-g++
                         # outputs to dist/, links -static, no MSVC runtime
```

MSVC equivalent (run on a Windows lab box):

```bat
cl /O2 /EHsc /D_WIN32_WINNT=0x0601 src\loader.cpp /link shell32.lib /out:dist\loader_x64.exe
cl /O2 /EHsc /LD src\payload.cpp /link /out:dist\payload_x64.dll
```

## Test method

### Static checks (no target process)

```sh
x86_64-w64-mingw32-objdump -f dist/loader_x64.exe        # pei-x86-64
x86_64-w64-mingw32-objdump -p dist/loader_x64.exe | grep "DLL Name"
#   ADVAPI32, KERNEL32, msvcrt, SHELL32  -> no ws2_32, no wininet, no winhttp
x86_64-w64-mingw32-objdump -p dist/payload_x64.dll | sed -n '/Name Pointer/,+3p'
#   PayloadStart, PayloadStop
```

Full automated cycle (Linux + wine64, or adapt paths for the Windows VM):

```sh
bash demo/run_demo.sh          # starts demo/lab/explorer.exe, injects, verifies, unloads
cat demo/demo_output.txt       # expected output (regenerate with: bash demo/run_demo.sh)
```

### Manual lab procedure (isolated Windows VM)

1. Copy `dist/` to the VM. Start the stand-in target (or use the real
   explorer.exe of the lab VM - same image name):
   `demo\lab\explorer.exe` -> prints `t02-demo-target pid=<N>`.
2. `loader_x64.exe --target explorer.exe` -> expect `[+] payload_x64.dll loaded @ 0x...`, exit 0.
3. `loader_x64.exe --list` -> `[+] payload_x64.dll loaded @ ...`.
4. `%TEMP%\t02\loaded.marker` appears; `payload.log` grows one `tick` line every 2 s.
5. `loader_x64.exe --unload` -> stop flag, 3 s wait, `[+] payload_x64.dll unloaded`, exit 0.
6. `loader_x64.exe --list` -> `[-] payload_x64.dll not loaded`.
7. `uninstall.bat` -> stop flag, unload, `%TEMP%\t02` removed.
8. Negative checks: `--dll payload_x86.dll` with the x64 loader -> arch guard
   exit 1; `--target nosuch.exe` -> exit 1; no access to a Protected-process
   target (e.g. `MsMpEng.exe`) -> `OpenProcess failed: 5 (Access is denied)`.

### Expected results (from this repo's wine run)

```
[*] target explorer.exe pid=32
[*] remote LoadLibraryW @ 0x000000007B60E0F0
[+] payload_x64.dll loaded in target @ 0x0000000353160000
[+] payload_x64.dll loaded @ 0x0000000353160000      (--list)
[*] remote FreeLibrary returned 1
[+] payload_x64.dll unloaded from target
[-] payload_x64.dll not loaded in explorer.exe       (--list after unload)
```

## Defensive notes (what to look for)

- `CreateRemoteThread` into a running `explorer.exe` from a console EXE; the
  target's module list gains a DLL whose path sits outside `System32`.
- Remote thread start address resolves inside `kernel32!LoadLibraryW` /
  `kernel32!FreeLibrary` - the usual loader-target heuristic.
- New `%TEMP%\t02\` directory with `loaded.marker`, `payload.log`, `stop.flag`;
  a thread in explorer.exe writing every 2 s.
- No network, no registry, no service, no Run key: this build is deliberately
  non-persistent, so an `explorer.exe` restart removes everything.

## Caveat

Runs only as the same user + architecture as the target; cross-bitness
injection (x86 loader -> x64 explorer, or vice versa) is rejected by the arch
guard - use the matching pair, or build the payload as a same-arch DLL and
confirm the target is not a Protected Process Light (`OpenProcess` will fail
with ERROR_ACCESS_DENIED).
