@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist "logs" mkdir "logs"
set "LAUNCH_LOG=%CD%\logs\headless_launcher.log"
set "PYTHON=%CD%\.venv\Scripts\python.exe"

if not exist "%PYTHON%" (
    echo [ERROR] Virtual environment not found. Run setup_windows.bat first.
    pause
    exit /b 1
)

"%PYTHON%" -m soc_monitor.diagnostics --headless --config "%CD%\config.json"
if errorlevel 1 (
    echo.
    echo [ERROR] Headless preflight checks failed.
    pause
    exit /b 1
)

echo.
echo SOC Monitoring is running without the dashboard.
echo Press Ctrl+C to stop it cleanly.
echo Runtime logs: "%CD%\logs\soc_monitor.log"
echo.

"%PYTHON%" main.py --headless --config "%CD%\config.json" >> "%LAUNCH_LOG%" 2>&1
set "APP_EXIT=%ERRORLEVEL%"

if not "%APP_EXIT%"=="0" (
    echo [ERROR] Headless monitoring exited with code %APP_EXIT%.
    type "%LAUNCH_LOG%"
)

pause
exit /b %APP_EXIT%
