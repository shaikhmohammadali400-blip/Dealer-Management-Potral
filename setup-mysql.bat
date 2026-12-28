@echo off
title DMP MySQL Setup Helper
cd /d "%~dp0"

echo ========================================================
echo   DMP MySQL Database Schema Setup
echo ========================================================
echo.

if exist "C:\xampp\mysql\bin\mysql.exe" (
  echo Found XAMPP MySQL. Importing schema.sql...
  "C:\xampp\mysql\bin\mysql.exe" -u root < schema.sql
  if not errorlevel 1 (
    echo [OK] Schema imported into XAMPP MySQL successfully!
    pause
    exit /b 0
  )
)

if exist "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" (
  echo Found MySQL Server 8.0. Enter your root password when prompted:
  "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p < schema.sql
  if not errorlevel 1 (
    echo [OK] Schema imported into MySQL Server 8.0 successfully!
    pause
    exit /b 0
  )
)

echo.
echo [INFO] Or just update DB_PASSWORD in .env and run start-dmp.bat!
echo The server automatically creates the database, tables, and views.
pause
