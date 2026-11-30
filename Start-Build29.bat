@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Build29-Installer.ps1"
if errorlevel 1 (
  echo.
  echo Build 29 encountered an error. See the message above.
  pause
)
endlocal
