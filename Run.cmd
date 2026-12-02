@echo off
rem Launcher for Start-OvalFleet.ps1 (bypasses execution policy).
rem Requires administrator rights.
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

net session >nul 2>&1
if errorlevel 1 (
    echo Administrator rights required. Right-click - Run as administrator.
    pause
    exit /b 1
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0Start-OvalFleet.ps1" %*
if errorlevel 1 pause
endlocal
