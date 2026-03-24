@echo off
setlocal

REM Run Secure Transfer Web UI in a local venv.
cd /d "%~dp0"
set "PID_FILE=.web_app.pid"
set "LOG_FILE=web_app.log"
set "ERR_FILE=web_app.err.log"

if not exist ".venv\Scripts\python.exe" (
  echo Creating venv...
  python -m venv .venv
  if errorlevel 1 (
    echo Failed to create venv. Make sure Python is installed and on PATH.
    pause
    exit /b 1
  )
)

if exist "%PID_FILE%" (
  echo Existing server PID file found. Attempting to stop old server first...
  call stop_web.bat >nul 2>nul
)

echo Installing dependencies...
".venv\Scripts\python.exe" -m pip --version
".venv\Scripts\python.exe" -m pip install --upgrade -r requirements.txt
if errorlevel 1 (
  echo Dependency install failed.
  pause
  exit /b 1
)

echo Starting web app in background...
for /f %%i in ('powershell -NoProfile -Command "$p = Start-Process -FilePath '.\.venv\Scripts\python.exe' -ArgumentList 'web_app.py' -WorkingDirectory '.' -RedirectStandardOutput '%LOG_FILE%' -RedirectStandardError '%ERR_FILE%' -PassThru; $p.Id"') do set "WEB_PID=%%i"

if "%WEB_PID%"=="" (
  echo Failed to start server.
  pause
  exit /b 1
)

> "%PID_FILE%" echo %WEB_PID%
echo Server started. PID: %WEB_PID%
echo Log file: %LOG_FILE%
echo Open on phone: http://192.168.1.190:5000
echo To stop: double-click stop_web.bat
pause
