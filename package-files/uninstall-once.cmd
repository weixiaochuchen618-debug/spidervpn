@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\uninstall.ps1" -Elevate %*
echo.
pause
