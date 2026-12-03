@echo off
rem Launcher for Test-ArmSessions.ps1 (bypasses execution policy).
rem Usage: Test-Sessions.cmd -ArmListPath ".\Arms.xlsx"
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0Test-ArmSessions.ps1" %*
endlocal
