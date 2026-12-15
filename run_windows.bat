@echo off
setlocal
cd /d "%~dp0"

echo [WORMAKH RASAN] Detecting Python...

set "PYTHON_CMD="
py -3.11 --version >nul 2>nul
if not errorlevel 1 set "PYTHON_CMD=py -3.11"

if not defined PYTHON_CMD (
  py -3.12 --version >nul 2>nul
  if not errorlevel 1 set "PYTHON_CMD=py -3.12"
)

if not defined PYTHON_CMD (
  python -c "import sys; raise SystemExit(0 if sys.version_info[:2] in ((3,11),(3,12)) else 1)" >nul 2>nul
  if not errorlevel 1 set "PYTHON_CMD=python"
)

if not defined PYTHON_CMD (
  echo.
  echo ERROR: Python 3.11 or 3.12 was not found.
  echo Install Python 3.11 from python.org and enable the Python Launcher.
  echo Then run this file again.
  pause
  exit /b 1
)

echo Using:
%PYTHON_CMD% --version
echo.

if not exist "backend\.venv\Scripts\python.exe" (
  if exist "backend\.venv" rmdir /s /q "backend\.venv"
  echo Creating project virtual environment...
  %PYTHON_CMD% -m venv "backend\.venv"
  if errorlevel 1 (
    echo ERROR: Could not create the virtual environment.
    pause
    exit /b 1
  )
)

call "backend\.venv\Scripts\activate.bat"
if errorlevel 1 (
  echo ERROR: Could not activate the virtual environment.
  pause
  exit /b 1
)

echo Installing project dependencies into the virtual environment...
python -m pip install --upgrade pip
if errorlevel 1 (
  echo ERROR: pip upgrade failed.
  pause
  exit /b 1
)
python -m pip install -r "backend\requirements.txt"
if errorlevel 1 (
  echo ERROR: Dependency installation failed.
  pause
  exit /b 1
)

echo.
echo Starting WORMAKH RASAN...
echo Open http://127.0.0.1:8000 in your browser.
echo Keep this window open while using the app.
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
pause
