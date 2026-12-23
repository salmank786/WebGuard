@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" configure_email.py
) else (
  py -3 configure_email.py
)
echo.
pause
endlocal
