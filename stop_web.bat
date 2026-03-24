@echo off
setlocal
cd /d "%~dp0"

set "PID_FILE=.web_app.pid"
set "TARGET_PORT=5000"

if exist "%PID_FILE%" (
  set /p WEB_PID=<"%PID_FILE%"
  if not "%WEB_PID%"=="" (
    powershell -NoProfile -Command "try { Stop-Process -Id %WEB_PID% -ErrorAction Stop } catch {}"
  )
)

powershell -NoProfile -Command "$listeners = Get-NetTCPConnection -LocalPort %TARGET_PORT% -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; if ($listeners) { foreach ($procId in $listeners) { try { Stop-Process -Id $procId -Force -ErrorAction Stop } catch {} } }; Start-Sleep -Milliseconds 300; $left = Get-NetTCPConnection -LocalPort %TARGET_PORT% -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; if ($left) { Write-Output ('Still listening: ' + ($left -join ',')); exit 1 } else { Write-Output 'Server is now OFF.'; exit 0 }"
if errorlevel 1 (
  echo Could not fully stop server on port %TARGET_PORT%.
)

del /q "%PID_FILE%" >nul 2>nul
pause
