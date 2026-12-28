@echo off
title Install DMP Always-On Background Service
cd /d "%~dp0"

echo ========================================================
echo   Dealer Management Portal (DMP) - Always-On Setup
echo ========================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js not found in PATH.
  pause
  exit /b 1
)

call npm.cmd run check-db
if errorlevel 1 (
  echo [ERROR] MySQL check failed. Make sure MySQL is running and .env is configured.
  pause
  exit /b 1
)

echo Creating hidden background launcher (run-hidden.vbs)...
(
  echo Set WshShell = CreateObject("WScript.Shell"^)
  echo WshShell.CurrentDirectory = "%~dp0"
  echo WshShell.Run "cmd /c node server.js >> dmp-server.log 2>&1", 0, False
) > "%~dp0run-hidden.vbs"

set "STARTUP_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
copy /Y "%~dp0run-hidden.vbs" "%STARTUP_DIR%\DMP_Portal_Autostart.vbs" >nul
if errorlevel 1 (
  echo [WARN] Could not copy to Windows Startup folder.
) else (
  echo [OK] Added to Windows Startup folder! DMP will auto-start on every login.
)

REM Stop any existing instance on port 4123 first
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":4123 " ^| findstr "LISTENING"') do (
  taskkill /F /PID %%a >nul 2>&1
)

echo Starting DMP Portal in background right now...
wscript.exe "%~dp0run-hidden.vbs"
timeout /t 3 /nobreak >nul

echo.
echo [DONE] DMP Portal is running in the background!
echo   - This PC    : http://localhost:4123
echo   - Server Log : dmp-server.log
echo   - To stop    : run stop-dmp.bat
echo.
start "" "http://localhost:4123"
pause
