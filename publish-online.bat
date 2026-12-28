@echo off
title DMP Public HTTPS Publisher (Mobile & Any Platform)
cd /d "%~dp0"

echo ========================================================
echo   Dealer Management Portal (DMP) - Public HTTPS Access
echo ========================================================
echo.

REM Ensure local DMP server is running on port 4123
netstat -ano | findstr ":4123 " | findstr "LISTENING" >nul 2>&1
if errorlevel 1 (
  echo Starting local DMP server in background...
  if exist "%~dp0run-hidden.vbs" (
    wscript.exe "%~dp0run-hidden.vbs"
  ) else (
    start /B "" cmd /c "node server.js >> dmp-server.log 2>&1"
  )
  timeout /t 3 /nobreak >nul
)

set "CF_BIN="
where cloudflared >nul 2>nul
if not errorlevel 1 set "CF_BIN=cloudflared"
if not defined CF_BIN if exist "%~dp0tools\cloudflared.exe" set "CF_BIN=%~dp0tools\cloudflared.exe"

if not defined CF_BIN (
  echo Downloading portable Cloudflare Tunnel (no admin required)...
  if not exist "%~dp0tools" mkdir "%~dp0tools"
  powershell -NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile '%~dp0tools\cloudflared.exe'"
  if exist "%~dp0tools\cloudflared.exe" set "CF_BIN=%~dp0tools\cloudflared.exe"
)

if not defined CF_BIN (
  echo [ERROR] Could not locate or download cloudflared.
  echo You can manually download cloudflared-windows-amd64.exe and put it in tools\cloudflared.exe
  pause
  exit /b 1
)

echo.
echo Starting encrypted HTTPS tunnel to http://localhost:4123 ...
echo Copy the "https://....trycloudflare.com" link below and open it
echo in Google Chrome / Safari on ANY mobile, laptop, or network!
echo Keep this window open while you want internet access enabled.
echo.
"%CF_BIN%" tunnel --url http://localhost:4123
pause
