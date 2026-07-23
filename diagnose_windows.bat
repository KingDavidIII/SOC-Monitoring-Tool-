@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found. Run setup_windows.bat first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m soc_monitor.diagnostics --config "%CD%\config.json"
set "RESULT=%ERRORLEVEL%"
echo.
if "%RESULT%"=="0" (
    echo Required runtime checks passed.
) else (
    echo One or more required runtime checks failed.
)
pause
exit /b %RESULT%
