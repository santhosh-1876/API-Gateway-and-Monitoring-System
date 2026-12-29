@echo off
cd /d "%~dp0"
where node >nul 2>&1
if errorlevel 1 (
  echo Install Node.js 22.13 or newer and reopen this file.
  pause
  exit /b 1
)
if not exist node_modules\express (
  call npm ci
  if errorlevel 1 (
    echo Dependency installation failed. Check the internet connection.
    pause
    exit /b 1
  )
)
call npm start
pause
