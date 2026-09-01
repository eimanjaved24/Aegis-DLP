@echo off
REM ============================================================================
REM stop.bat -- stop the local dev stack started by run.bat
REM
REM Finds whatever is listening on the dev ports (4000 = manager server,
REM 5173 = frontend) and force-kills it, then closes the labeled dev
REM windows as a best-effort cleanup.
REM
REM NOTE: this kills ANY process listening on those ports, not just the
REM ones run.bat started -- don't run it while something else you care
REM about is using 4000 or 5173.
REM ============================================================================
setlocal

echo Stopping the local dev stack...

set "FOUND="

REM Two-stage literal filter: findstr splits space-separated patterns into
REM multiple search strings, so a regex like ":4000 .*LISTENING" would match
REM EVERY listening socket on the machine. /c: keeps each pattern literal:
REM first match ":4000 " (a space after the port, so :40000 never matches),
REM then only LISTENING rows -- the listener's own PID, nothing else.
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /c:":4000 " ^| findstr /c:"LISTENING"') do (
  echo   Stopping PID %%p ^(listening on :4000^)...
  taskkill /PID %%p /F >nul 2>nul
  set "FOUND=1"
)
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /c:":5173 " ^| findstr /c:"LISTENING"') do (
  echo   Stopping PID %%p ^(listening on :5173^)...
  taskkill /PID %%p /F >nul 2>nul
  set "FOUND=1"
)

if not defined FOUND (
  echo   Nothing was listening on :4000 or :5173 -- nothing to stop.
) else (
  echo   Processes stopped.
)

echo   Closing the "Manager Server" / "Manager Frontend" windows ^(best effort^)...
taskkill /FI "WINDOWTITLE eq Manager Server*" /F >nul 2>nul
taskkill /FI "WINDOWTITLE eq Manager Frontend*" /F >nul 2>nul

echo Done.
exit /b 0
