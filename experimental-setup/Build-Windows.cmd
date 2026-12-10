@echo off
setlocal
rem No execution-policy bypass; local policy may block this script.
powershell.exe -NoProfile -File "%~dp0build-windows.ps1"
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo Build failed. No installation-ready build has been produced.
pause
exit /b %result%
