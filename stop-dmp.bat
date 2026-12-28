@echo off
title Stop DMP Portal Server
cd /d "%~dp0"

echo Stopping any running DMP server on port 4123...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":4123 " ^| findstr "LISTENING"') do (
  echo Stopping PID %%a...
  taskkill /F /PID %%a >nul 2>&1
)
set "STARTUP_VBS=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\DMP_Portal_Autostart.vbs"
if exist "%STARTUP_VBS%" (
  echo Note: Auto-start is enabled in "%STARTUP_VBS%".
  echo Delete that file if you want to disable automatic startup on reboot.
)
echo [OK] DMP server stopped.
pause
