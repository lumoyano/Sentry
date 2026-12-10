@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0presentation-setup.ps1" %*
set "presentationExit=%ERRORLEVEL%"
echo.
pause
exit /b %presentationExit%
