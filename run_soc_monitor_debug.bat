@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found. Run setup_windows.bat first.
    pause
    exit /b 1
)

cls
echo SOC Monitoring debug launcher
echo =============================
echo Python: %CD%\.venv\Scripts\python.exe
echo Project: %CD%
echo.

".venv\Scripts\python.exe" -m soc_monitor.diagnostics --config "%CD%\config.json"
if errorlevel 1 (
    echo.
    echo Preflight failed.
    pause
    exit /b 1
)

echo.
echo Starting dashboard. Keep this window open to see runtime messages.
echo.
".venv\Scripts\python.exe" main.py --config "%CD%\config.json"
set "APP_EXIT=%ERRORLEVEL%"

echo.
echo SOC Monitoring exited with code %APP_EXIT%.
pause
exit /b %APP_EXIT%
