@echo off
rem Double-click this file to set up and start eleVADR on a new Windows computer.
rem It runs Install-eleVADR.ps1, which installs what is missing and does everything else.
cd /d "%~dp0"
title eleVADR setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-eleVADR.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
  echo Setup finished.
) else (
  echo Setup did not finish. Read the red message above. You can run this file again; it continues where it stopped.
)
echo.
pause
exit /b %RC%
