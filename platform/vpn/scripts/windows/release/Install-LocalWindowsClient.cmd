@echo off
setlocal
set "SCRIPT=%~dp0Install-LocalWindowsClient.ps1"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
exit /b %ERRORLEVEL%
