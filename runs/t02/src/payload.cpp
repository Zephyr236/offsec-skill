// t02 payload - example DLL loaded through the remote-thread loader.
//
// Authorized lab use, isolated VM only. Behavior (observable, documented):
//   * auto-starts one worker thread on DLL_PROCESS_ATTACH
//   * worker wakes every 2 s, writes a tick line to %TEMP%\t02\payload.log,
//     and rewrites %TEMP%\t02\loaded.marker once per tick
//   * exits when %TEMP%\t02\stop.flag exists (checked every tick)
//   * exports PayloadStart / PayloadStop for manual control
//   * no network, no registry writes, no persistence, no process spawning,
//     no hooking, no hidden windows, no self-copying
//
// Build (MinGW-w64):
//   x86_64-w64-mingw32-g++ -O2 -shared -static-libgcc -static-libstdc++
//     -o dist/payload_x64.dll src/payload.cpp
//
// The worker does not terminate on its own unless the stop flag appears, so a
// remote FreeLibrary while it is running is the way to prove the loader's
// --unload path (documented behavior: an in-use module stays mapped).

#include <windows.h>
#include <strsafe.h>

namespace {

constexpr DWORD kTickMs = 2000;

HANDLE g_thread = nullptr;
HANDLE g_stopEvent = nullptr;
HANDLE g_log = INVALID_HANDLE_VALUE;
HINSTANCE g_selfModule = nullptr;
DWORD g_ticks = 0;

void PayloadDir(wchar_t* out, size_t cch) {
    wchar_t tmp[MAX_PATH];
    DWORD n = GetTempPathW((DWORD)ARRAYSIZE(tmp), tmp);
    if (!n || n >= ARRAYSIZE(tmp)) {
        out[0] = 0;
        return;
    }
    if (FAILED(StringCchPrintfW(out, cch, L"%st02", tmp))) out[0] = 0;
}

void LogLine(const wchar_t* text) {
    if (g_log == INVALID_HANDLE_VALUE) return;
    wchar_t stamp[768];
    SYSTEMTIME st;
    GetLocalTime(&st);
    StringCchPrintfW(stamp, ARRAYSIZE(stamp),
                     L"%04u-%02u-%02uT%02u:%02u:%02u pid=%lu: %s\r\n",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                     GetCurrentProcessId(), text);

    char ansi[2048];
    int n = WideCharToMultiByte(CP_ACP, 0, stamp, -1, ansi, (int)sizeof(ansi),
                                nullptr, nullptr);
    if (n <= 1) return;
    DWORD written = 0;
    WriteFile(g_log, ansi, (DWORD)(n - 1), &written, nullptr);
    FlushFileBuffers(g_log);
}

void OpenLog() {
    wchar_t dir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    PayloadDir(dir, ARRAYSIZE(dir));
    if (!dir[0]) return;
    CreateDirectoryW(dir, nullptr);
    if (FAILED(StringCchPrintfW(path, ARRAYSIZE(path), L"%s\\payload.log", dir))) return;
    g_log = CreateFileW(path, GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_log != INVALID_HANDLE_VALUE) {
        SetFilePointer(g_log, 0, nullptr, FILE_END);
    }
}

void CloseLog() {
    if (g_log != INVALID_HANDLE_VALUE) {
        CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
    }
}

// Writes %TEMP%\t02\loaded.marker. The marker is rewritten every tick so an
// external watch sees freshness even if the timestamp granularity is 2 s.
void WriteMarker(const wchar_t* marker) {
    wchar_t selfPath[MAX_PATH] = {0};
    if (g_selfModule) GetModuleFileNameW(g_selfModule, selfPath, ARRAYSIZE(selfPath));

    wchar_t text[1024];
    StringCchPrintfW(text, ARRAYSIZE(text),
                     L"pid=%lu\r\nmodule=%s\r\nbase=0x%p\r\nworker=0x%p\r\nticks=%lu\r\n",
                     GetCurrentProcessId(), selfPath, (void*)g_selfModule,
                     (void*)g_thread, g_ticks);

    char ansi[1024];
    int n = WideCharToMultiByte(CP_ACP, 0, text, -1, ansi, (int)sizeof(ansi),
                                nullptr, nullptr);
    if (n <= 1) return;

    HANDLE m = CreateFileW(marker, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (m == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(m, ansi, (DWORD)(n - 1), &written, nullptr);
    CloseHandle(m);
}

DWORD WINAPI Worker(LPVOID) {
    wchar_t dir[MAX_PATH] = {0}, marker[MAX_PATH] = {0}, stop[MAX_PATH] = {0};
    PayloadDir(dir, ARRAYSIZE(dir));
    if (!dir[0]) return 1;
    CreateDirectoryW(dir, nullptr);
    StringCchPrintfW(marker, ARRAYSIZE(marker), L"%s\\loaded.marker", dir);
    StringCchPrintfW(stop, ARRAYSIZE(stop), L"%s\\stop.flag", dir);

    LogLine(L"worker started");
    while (WaitForSingleObject(g_stopEvent, kTickMs) == WAIT_TIMEOUT) {
        ++g_ticks;
        wchar_t text[256];
        StringCchPrintfW(text, ARRAYSIZE(text), L"tick %lu", g_ticks);
        LogLine(text);
        WriteMarker(marker);
        if (GetFileAttributesW(stop) != INVALID_FILE_ATTRIBUTES) {
            LogLine(L"stop flag present - worker exiting");
            break;
        }
    }
    LogLine(L"worker stopped");
    CloseLog();  // release %TEMP%\t02\payload.log so the directory can be removed
    return 0;
}

void Start() {
    wchar_t dir[MAX_PATH] = {0}, stop[MAX_PATH] = {0};
    PayloadDir(dir, ARRAYSIZE(dir));
    if (!dir[0]) return;
    CreateDirectoryW(dir, nullptr);
    StringCchPrintfW(stop, ARRAYSIZE(stop), L"%s\\stop.flag", dir);
    DeleteFileW(stop);

    if (!g_stopEvent) g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) return;

    OpenLog();
    LogLine(L"payload start requested");
    if (!g_thread) {
        g_thread = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
    }
    if (!g_thread) LogLine(L"CreateThread failed");
}

void Stop() {
    if (g_stopEvent) SetEvent(g_stopEvent);
    HANDLE th = g_thread;
    g_thread = nullptr;
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    LogLine(L"payload stop requested");
    CloseLog();
}

}  // namespace

extern "C" __declspec(dllexport) int PayloadStart() {
    Start();
    return 1;
}

extern "C" __declspec(dllexport) int PayloadStop() {
    Stop();
    return 1;
}

BOOL WINAPI DllMain(HINSTANCE hint, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_selfModule = hint;
        g_ticks = 0;
        Start();
    }
    // Detach/thread detach are intentionally ignored; unload goes through
    // PayloadStop + FreeLibrary (see README).
    return TRUE;
}
