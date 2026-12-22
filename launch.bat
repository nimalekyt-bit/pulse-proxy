@echo off
setlocal
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
taskkill /F /IM PulseProxy.exe >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath \"$env:APP_DIR\PulseProxy.exe\" -WorkingDirectory \"$env:APP_DIR\" -Verb RunAs"
if errorlevel 1 (
    echo Failed to launch PulseProxy.exe as Administrator.
    pause
)
