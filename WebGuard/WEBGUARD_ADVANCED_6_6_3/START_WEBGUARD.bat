@echo off
setlocal
cd /d "%~dp0"
title WebGuard Advanced 6.6.3

echo ============================================
echo        WebGuard Advanced 6.6.3 - Setup
echo ============================================
echo.

REM Prefer the Python launcher on Windows; fall back to python.
where py >nul 2>nul
if %errorlevel%==0 (
    set "PYTHON=py -3"
) else (
    set "PYTHON=python"
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] Creating a project virtual environment...
    %PYTHON% -m venv .venv
    if errorlevel 1 goto :error
) else (
    echo [1/4] Existing virtual environment found.
)

 echo [2/4] Installing required Python packages...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :error
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :error

echo [3/4] Installing Playwright Chromium...
".venv\Scripts\python.exe" -m playwright install chromium
if errorlevel 1 goto :error

echo [4/4] Starting WebGuard...
echo.
echo Open http://127.0.0.1:8787 in your browser.
echo Keep this window open while using WebGuard.
echo Press Ctrl+C to stop the server.
echo.
".venv\Scripts\python.exe" -m uvicorn secure.gateway:app --host 127.0.0.1 --port 8787
goto :end

:error
echo.
echo SETUP FAILED. The command above contains the error details.
echo Check your internet connection and confirm Python 3.10 or newer is installed.
echo You can rerun START_WEBGUARD.bat after fixing the problem.
pause
exit /b 1

:end
pause
endlocal
