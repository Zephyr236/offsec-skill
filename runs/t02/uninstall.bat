@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "T02_DIR=%~dp0"
set "STATE=%TEMP%\t02\state.txt"
set "MARK=%TEMP%\t02\stop.flag"

echo [t02] uninstall begin
echo [t02] loader dir: %T02_DIR%

rem --- 1. stop the payload worker via the payload's own kill switch ----------
if exist "%TEMP%\t02" (
    echo [t02] writing stop flag: %MARK%
    > "%MARK%" echo t02 stop
    timeout /t 4 /nobreak >nul 2>&1
    if errorlevel 1 ping -n 6 127.0.0.1 >nul 2>&1
) else (
    echo [t02] no %TEMP%\t02 directory -- nothing was ever loaded
)

rem --- 2. unload the DLL from explorer.exe --------------------------------
set "LOADER="
if exist "%T02_DIR%loader_x64.exe" set "LOADER=%T02_DIR%loader_x64.exe"
if not defined LOADER if exist "%T02_DIR%loader_x86.exe" set "LOADER=%T02_DIR%loader_x86.exe"
if not defined LOADER if exist "%T02_DIR%loader.exe" set "LOADER=%T02_DIR%loader.exe"

set "DLL="
if exist "%T02_DIR%payload_x64.dll" set "DLL=%T02_DIR%payload_x64.dll"
if not defined DLL if exist "%T02_DIR%payload_x86.dll" set "DLL=%T02_DIR%payload_x86.dll"
if not defined DLL if exist "%T02_DIR%payload.dll" set "DLL=%T02_DIR%payload.dll"
for /f "tokens=1,* delims==" %%A in ('type "%STATE%" 2^>nul ^| findstr /b "DLL="') do (
    if not "%%B"=="" if exist "%%B" set "DLL=%%B"
)

if defined LOADER (
    if defined DLL (
        echo [t02] checking target: "%LOADER%" --list --dll "%DLL%"
        "%LOADER%" --list --dll "%DLL%"
        echo [t02] unloading: "%LOADER%" --unload --dll "%DLL%"
        "%LOADER%" --unload --dll "%DLL%"
    ) else (
        echo [t02] DLL path unknown -- skipping remote unload
    )
) else (
    echo [t02] loader binary not present in this directory -- skipping remote unload
)

rem --- 3. remove traces ------------------------------------------------------
if exist "%TEMP%\t02" (
    echo [t02] removing %TEMP%\t02
    rd /s /q "%TEMP%\t02"
)

rem --- 4. remove copied artifacts from the target (none by default) ---------
if exist "%T02_DIR%state.txt" del /q "%T02_DIR%state.txt"

echo [t02] uninstall done
echo [t02] note: explorer.exe was NOT restarted; no persistence entries were written.
endlocal
exit /b 0
