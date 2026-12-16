@echo off
rem xct-win8bridge teardown -- reverse launch.bat.
rem Optional flag: --quiet / -q (skip color + pause; used by automated cleanup).

setlocal
cd /d "%~dp0"

set "QUIET=0"
if /I "%~1"=="--quiet" set "QUIET=1"
if /I "%~1"=="-q"      set "QUIET=1"

net session >nul 2>&1
if errorlevel 1 (
    echo [*] Relaunching elevated...
    set "XCT_SELF=%~f0"
    set "XCT_ARGS=%*"
    powershell -NoProfile -Command "if ($env:XCT_ARGS) { Start-Process -FilePath $env:XCT_SELF -ArgumentList $env:XCT_ARGS -Verb RunAs } else { Start-Process -FilePath $env:XCT_SELF -Verb RunAs }"
    exit /b
)

if "%QUIET%"=="0" (
    title xct-win8bridge stop
    color 0C
)

echo.
echo [*] Disabling WinINET proxy...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul
rem Notify running WinINET consumers immediately (INTERNET_OPTION_SETTINGS_CHANGED=39, REFRESH=37).
powershell -NoProfile -Command "Add-Type -Namespace Xct -Name WinInet -MemberDefinition '[DllImport(\"wininet.dll\",SetLastError=true)] public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l);'; [void][Xct.WinInet]::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0); [void][Xct.WinInet]::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)" >nul 2>&1

echo [*] Resetting WinHTTP proxy...
netsh winhttp reset proxy >nul

echo [*] Stopping helpers...
taskkill /F /IM mitmdump.exe      >nul 2>&1
taskkill /F /IM mitmweb.exe       >nul 2>&1
taskkill /F /IM ticket_server.exe >nul 2>&1

rem Clear the published bridge port so a fresh launch.bat picks a
rem genuinely-free port (and the win8pass shim sees no stale value if
rem it loads while the bridge is down). The ACL'd parent dir stays.
del "%ProgramData%\xct\bridge_port" >nul 2>&1
del "%TEMP%\xct_watcher.vbs"        >nul 2>&1

echo.
echo   Stopped. Proxies disabled, helpers terminated.
echo   Loopback exemptions + mitmproxy CA remain installed
echo   (re-runs of launch.bat are faster this way).
echo.
if "%QUIET%"=="0" timeout /t 2 /nobreak >nul
