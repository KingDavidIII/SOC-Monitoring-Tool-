@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist "logs" mkdir "logs"
set "LAUNCH_LOG=%CD%\logs\launcher.log"
set "PYTHON=%CD%\.venv\Scripts\python.exe"

> "%LAUNCH_LOG%" echo [%DATE% %TIME%] SOC Monitoring launcher started

if not exist "%PYTHON%" (
    echo.
    echo [ERROR] Virtual environment not found:
    echo         %PYTHON%
    echo.
    echo Run setup_windows.bat first.
    >> "%LAUNCH_LOG%" echo [ERROR] Virtual environment not found: %PYTHON%
    pause
    exit /b 1
)

"%PYTHON%" -m soc_monitor.diagnostics --config "%CD%\config.json" >> "%LAUNCH_LOG%" 2>&1
if errorlevel 1 (
    echo.
    echo [ERROR] SOC Monitoring preflight checks failed.
    echo.
    type "%LAUNCH_LOG%"
    echo.
    echo Diagnostic log: "%LAUNCH_LOG%"
    pause
    exit /b 1
)

"%PYTHON%" main.py --config "%CD%\config.json" >> "%LAUNCH_LOG%" 2>&1
set "APP_EXIT=%ERRORLEVEL%"

if not "%APP_EXIT%"=="0" (
    echo.
    echo [ERROR] SOC Monitoring exited with code %APP_EXIT%.
    echo.
    type "%LAUNCH_LOG%"
    echo.
    echo Detailed application log: "%CD%\logs\soc_monitor.log"
    echo Launcher log: "%LAUNCH_LOG%"
    pause
)

exit /b %APP_EXIT%
