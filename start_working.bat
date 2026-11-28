@echo off
setlocal

rem Start the server-backed RCR matching client in the foreground.
rem Any arguments are forwarded to "rcr work", for example:
rem   start_working.bat --debug --once
rem   start_working.bat mcpe0132_ax86
rem An interactive console is asked whether to change the provider or model
rem for this run. Pass --provider/--model or set RCR_WORK_NO_PROMPT=1 to skip.
rem Override RCR_PYTHON or RCR_SERVER if needed.

cd /d "%~dp0"

if not defined RCR_PYTHON (
    if exist ".venv\Scripts\python.exe" (
        set "RCR_PYTHON=%CD%\.venv\Scripts\python.exe"
    ) else (
        set "RCR_PYTHON=python"
    )
)
"%RCR_PYTHON%" -c "import requests, rcr.client" >nul 2>&1
if errorlevel 1 (
    echo [RCR] Client dependencies are missing.
    echo [RCR] Install them with: "%RCR_PYTHON%" -m pip install -e .
    exit /b 1
)

if defined RCR_SERVER (
    echo [RCR] Starting work through %RCR_SERVER%
    echo [RCR] Press Ctrl+C to stop.
    "%RCR_PYTHON%" -m rcr work --server "%RCR_SERVER%" %*
) else (
    echo [RCR] Starting work through the saved or default matching server
    echo [RCR] Press Ctrl+C to stop.
    "%RCR_PYTHON%" -m rcr work %*
)
set "RCR_EXIT=%ERRORLEVEL%"

if not "%RCR_EXIT%"=="0" (
    echo [RCR] Work stopped with code %RCR_EXIT%.
)
exit /b %RCR_EXIT%
