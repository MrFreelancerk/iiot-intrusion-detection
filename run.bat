@echo off
rem Start the IIoT intrusion-detection application: double-click this file.
rem It runs run.ps1 (which prepares Python, the packages and the model on the first start)
rem and opens the application in the browser when it is ready.
rem Options of run.ps1 can be added, for example:  run.bat -PortNumber 5002
setlocal
cd /d "%~dp0"
title IIoT Intrusion Detection
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" -OpenBrowser %*
set "EXITCODE=%ERRORLEVEL%"
if not "%EXITCODE%"=="0" (
    echo.
    echo The application did not start or stopped with an error. Read the messages above.
    pause
)
endlocal & exit /b %EXITCODE%
