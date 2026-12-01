@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title Wi-Fi Site Survey Toolkit - Tech Laptop Setup ^& Pre-Flight Check
color 1F

echo ===============================================================================
echo       WI-FI SITE SURVEY TOOLKIT - TECH LAPTOP SETUP ^& PRE-FLIGHT CHECK
echo ===============================================================================
echo.

:: Step 0: Strip Windows SmartScreen "Mark of the Web" from unzipped/shared files
echo [*] Removing Windows download Zone.Identifier blocks (if any)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -Path '%~dp0' -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue" >nul 2>nul

:: Step 1: Locate a real working Python 3.8+ installation (skipping Windows Store stubs)
call :FIND_PYTHON
if defined PYTHON_EXE goto PYTHON_READY

echo [!] Working Python 3.8+ was NOT found on this laptop.
where winget >nul 2>nul
if errorlevel 1 (
    color 4F
    echo [!] Windows Package Manager ^(winget^) is not available on this system.
    echo     Please install Python 3.12 manually from https://www.python.org/downloads/
    echo     ^(Be sure to check "Add python.exe to PATH" during installation^).
    echo.
    pause
    exit /b 1
)

set "DO_PY=Y"
set /p DO_PY="[?] Install Python 3.12 automatically now via winget? (Y/n): "
if /i "!DO_PY!"=="N" (
    echo [-] Skipped Python installation. Python 3.8+ is required to run this toolkit.
    pause
    exit /b 1
)

echo.
echo [*] Installing Python 3.12 (User Scope + Add to PATH)... Please wait...
winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements --override "/passive InstallAllUsers=0 PrependPath=1 Include_launcher=1 Include_test=0"

call :FIND_PYTHON
if not defined PYTHON_EXE (
    color 4F
    echo [!] Python installation did not complete or requires reopening this window.
    echo     Close this window and re-run 0_Tech_Laptop_Setup.bat, or install from python.org.
    pause
    exit /b 1
)

:PYTHON_READY
for %%d in ("%PYTHON_EXE%") do set "PY_DIR=%%~dpd"
set "PATH=%PY_DIR%;%PY_DIR%Scripts;%PATH%"

:: Ensure user PATH permanently contains PY_DIR for all future terminals/.bat scripts
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir = '%PY_DIR%'.TrimEnd('\'); $uPath = [Environment]::GetEnvironmentVariable('Path', 'User'); if (-not $uPath) { $uPath = '' }; $parts = $uPath -split ';' | Where-Object { $_ }; if ($parts -notcontains $dir) { [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User') }" >nul 2>nul

echo.
"%PYTHON_EXE%" "%~dp0setup_check.py" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%~1"=="" pause
exit /b %EXIT_CODE%

:: -----------------------------------------------------------------------------
:: Subroutine: Locate real python.exe via PATH, py launcher, or standard folders
:: -----------------------------------------------------------------------------
:FIND_PYTHON
set "PYTHON_EXE="
for /f "delims=" %%p in ('where python 2^>nul') do (
    if not defined PYTHON_EXE (
        "%%p" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul
        if not errorlevel 1 set "PYTHON_EXE=%%p"
    )
)
if defined PYTHON_EXE exit /b 0

py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul
if not errorlevel 1 (
    for /f "delims=" %%p in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON_EXE=%%p"
)
if defined PYTHON_EXE exit /b 0

for %%v in (313 312 311 310 39 38) do (
    if not defined PYTHON_EXE if exist "%LocalAppData%\Programs\Python\Python%%v\python.exe" (
        "%LocalAppData%\Programs\Python\Python%%v\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%LocalAppData%\Programs\Python\Python%%v\python.exe"
    )
    if not defined PYTHON_EXE if exist "%ProgramFiles%\Python%%v\python.exe" (
        "%ProgramFiles%\Python%%v\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%ProgramFiles%\Python%%v\python.exe"
    )
)
exit /b 0
