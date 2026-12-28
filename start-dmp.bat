@echo off
title Dealer Management Portal (DMP) Server
cd /d "%~dp0"

echo ========================================================
echo   Dealer Management Portal (DMP) - Localhost Launcher
echo ========================================================
echo.

if not exist "node_modules" (
  echo Installing required packages...
  call npm.cmd install
  if errorlevel 1 (
    echo [ERROR] Package install failed.
    pause
    exit /b 1
  )
)

echo Checking MySQL connection...
call npm.cmd run check-db
if errorlevel 1 (
  echo.
  echo [!] MySQL is not reachable yet.
  echo     - If using XAMPP: open C:\xampp\xampp-control.exe and click START on MySQL.
  echo     - If using MySQL Server 8.0: open services.msc and start MySQL80.
  echo     - Check DB_PASSWORD inside .env file.
  echo.
  pause
  exit /b 1
)

echo.
echo Starting DMP Server at http://localhost:4123 ...
start "" "http://localhost:4123"
node server.js
pause
