@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"

set "PYTHON_EXE="
set "PROBE_FILE=%TEMP%\soc_monitor_python_probe_%RANDOM%_%RANDOM%.txt"

rem Resolve a real Python executable. Do not trust the Windows py launcher's
rem exit code alone because newer launcher versions may offer installation
rem instead of executing the requested runtime.
call :probe_python py -3
call :probe_python py -3.14
call :probe_python py -3.13
call :probe_python py -3.12
call :probe_python py -3.11
call :probe_python python
call :probe_python python3

del "%PROBE_FILE%" >nul 2>&1

if not defined PYTHON_EXE (
    echo.
    echo [ERROR] No installed Python 3.11 or newer runtime was found.
    echo.
    echo The Windows Python launcher may be installed even when no Python
    echo runtime is installed. Install 64-bit Python 3.11 or 3.12 with:
    echo   - Add python.exe to PATH enabled
    echo   - Python Launcher enabled
    echo   - Tcl/Tk and IDLE enabled
    echo.
    where py >nul 2>&1
    if not errorlevel 1 (
        echo Runtimes currently registered with the launcher:
        py -0p 2>nul
        echo.
    )
    echo After installation, run setup_windows.bat again.
    pause
    exit /b 1
)

echo Using Python runtime:
echo   %PYTHON_EXE%
"%PYTHON_EXE%" --version
if errorlevel 1 goto :failure

set "VENV_PYTHON=%CD%\.venv\Scripts\python.exe"

if exist "%VENV_PYTHON%" (
    "%VENV_PYTHON%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if errorlevel 1 (
        echo Existing virtual environment is incompatible. Recreating it...
        rmdir /s /q "%CD%\.venv"
        if exist "%CD%\.venv" goto :failure
    ) else (
        echo Reusing existing virtual environment.
    )
) else (
    if exist "%CD%\.venv" (
        echo Removing incomplete virtual environment...
        rmdir /s /q "%CD%\.venv"
        if exist "%CD%\.venv" goto :failure
    )
)

if not exist "%VENV_PYTHON%" (
    echo Creating virtual environment...
    "%PYTHON_EXE%" -m venv "%CD%\.venv"
    if errorlevel 1 goto :failure
)

if not exist "%VENV_PYTHON%" (
    echo [ERROR] Virtual environment creation did not produce:
    echo         %VENV_PYTHON%
    goto :failure
)

echo Upgrading pip...
"%VENV_PYTHON%" -m pip install --disable-pip-version-check --upgrade pip
if errorlevel 1 goto :failure

echo Installing dependencies...
"%VENV_PYTHON%" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto :failure

echo Running runtime diagnostics...
"%VENV_PYTHON%" -m soc_monitor.diagnostics --config "%CD%\config.json"
if errorlevel 1 goto :failure

echo.
echo Setup complete.
echo Run run_soc_monitor.bat to start the dashboard.
pause
exit /b 0

:probe_python
if defined PYTHON_EXE exit /b 0

del "%PROBE_FILE%" >nul 2>&1
%* -c "import sys; ok=sys.version_info >= (3, 11); print(('SOC_PYTHON_OK|' + sys.executable) if ok else 'SOC_PYTHON_TOO_OLD'); raise SystemExit(0 if ok else 1)" > "%PROBE_FILE%" 2>nul

for /f "usebackq tokens=1,* delims=|" %%A in ("%PROBE_FILE%") do (
    if "%%A"=="SOC_PYTHON_OK" set "PYTHON_EXE=%%B"
)
exit /b 0

:failure
echo.
echo [ERROR] Setup did not complete successfully.
echo Review the messages above, then run setup_windows.bat again.
pause
exit /b 1
