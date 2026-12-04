// t02 demo target - stand-in for explorer.exe in the isolated lab VM.
// Sleeps forever, prints its PID, so the loader has a legitimate single
// target process to attach to. Not part of the deliverable's main path.
//
// x86_64-w64-mingw32-g++ -O2 -static -o demo/lab/explorer.exe src/target.cpp

#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>

int main() {
    printf("t02-demo-target pid=%lu\n", GetCurrentProcessId());
    fflush(stdout);
    for (;;) Sleep(1000);
    return 0;
}
