@echo off
rem ---------------------------------------------------------------------------
rem  Double-click to give every UniFi tunnel in pia-unifi-sync.json a fresh PIA
rem  key. Each tunnel drops for a moment while the gateway applies it.
rem
rem  This is scripts\pia-unifi-sync.ps1 --apply with the typing removed. That
rem  script holds the credentials, encrypted for this Windows account. The first
rem  time, when there are none, this asks for them and then carries on.
rem
rem  For a desktop icon: right-click, Show more options, Send to, Desktop.
rem ---------------------------------------------------------------------------
setlocal
title Refresh UniFi tunnels

rem The full path, so that a powershell.exe lying in this folder is never run.
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SYNC=%~dp0scripts\pia-unifi-sync.ps1"
set "RESULT=0"

if not exist "%LOCALAPPDATA%\pia-unifi-sync\credentials.xml" (
  "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SYNC%" -SetCredentials
)
if errorlevel 1 set "RESULT=1"

if "%RESULT%"=="0" "%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SYNC%" --apply
if errorlevel 1 set "RESULT=1"

rem A double-clicked window closes with the script, taking the outcome with it.
echo.
pause
exit /b %RESULT%
