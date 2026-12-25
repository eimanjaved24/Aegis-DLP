@echo off
REM ============================================================================
REM run.bat -- start the full local dev stack (manager backend + frontend)
REM
REM Starts manager/server (npm run dev) and manager/frontend (npm run dev),
REM each in its own labeled window, after a few fail-fast pre-flight checks.
REM The agent is NOT started here -- it needs an enrollment code generated
REM from the running console first (see the notes printed at the end).
REM
REM Everything is relative to this script's own location (%~dp0), so it
REM works from anywhere / on any machine.
REM ============================================================================
setlocal

set "ROOT=%~dp0"

echo [1/6] Pre-flight checks...
echo.

REM -- 1. node / npm on PATH -----------------------------------------------------
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js not found on PATH.
  echo   Install it from https://nodejs.org/ and re-run this script.
  exit /b 1
)
where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] npm not found on PATH.
  echo   Install Node.js from https://nodejs.org/ ^(npm ships with it^) and re-run.
  exit /b 1
)
echo   [OK] node and npm found.

REM -- 2. .env files, with their required keys ----------------------------------
if not exist "%ROOT%manager\server\.env" (
  echo [ERROR] manager\server\.env not found.
  echo   Copy manager\server\.env.example to manager\server\.env and fill in:
  echo     SUPABASE_URL
  echo     SUPABASE_SERVICE_ROLE_KEY
  exit /b 1
)
for %%K in (SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY AGENT_UPDATE_SIGNING_PRIVATE_KEY) do (
  findstr /r /b "%%K=." "%ROOT%manager\server\.env" >nul 2>nul
  if errorlevel 1 (
    echo [ERROR] manager\server\.env is missing a value for %%K.
    echo   Copy manager\server\.env.example to manager\server\.env and fill in:
    echo     SUPABASE_URL
    echo     SUPABASE_SERVICE_ROLE_KEY
    echo     AGENT_UPDATE_SIGNING_PRIVATE_KEY ^(node scripts\generate-update-signing-key.js^)
    exit /b 1
  )
)
echo   [OK] manager\server\.env present with its required keys.

if not exist "%ROOT%manager\frontend\.env" (
  echo [ERROR] manager\frontend\.env not found.
  echo   Copy manager\frontend\.env.example to manager\frontend\.env and fill in:
  echo     VITE_SUPABASE_URL
  echo     VITE_SUPABASE_ANON_KEY
  echo     VITE_API_URL
  exit /b 1
)
for %%K in (VITE_SUPABASE_URL VITE_SUPABASE_ANON_KEY VITE_API_URL) do (
  findstr /r /b "%%K=." "%ROOT%manager\frontend\.env" >nul 2>nul
  if errorlevel 1 (
    echo [ERROR] manager\frontend\.env is missing a value for %%K.
    echo   Copy manager\frontend\.env.example to manager\frontend\.env and fill in:
    echo     VITE_SUPABASE_URL
    echo     VITE_SUPABASE_ANON_KEY
    echo     VITE_API_URL
    exit /b 1
  )
)
echo   [OK] manager\frontend\.env present with VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY and VITE_API_URL.

REM -- 3. dependencies (installed on first run, and again whenever a pull
REM    changed package-lock.json: a stale node_modules stops the backend) -----
call :deps manager\server
if errorlevel 1 exit /b 1
call :deps manager\frontend
if errorlevel 1 exit /b 1

echo.
echo [2/6] Starting the manager backend on :4000...
start "Manager Server" cmd /k "cd /d ""%ROOT%manager\server"" && npm run dev"

echo [3/6] Starting the manager frontend on :5173...
start "Manager Frontend" cmd /k "cd /d ""%ROOT%manager\frontend"" && npm run dev"

echo.
echo [4/6] Waiting for the backend to boot...
timeout /t 5 /nobreak >nul 2>nul || ping -n 6 127.0.0.1 >nul 2>nul

echo [5/6] Checking the backend health endpoint...
for /f "delims=" %%i in ('powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost:4000/health' -TimeoutSec 5; Write-Output ('HTTP ' + [int]$r.StatusCode) } catch { Write-Output 'unreachable' }"') do set "HEALTH=%%i"
if "%HEALTH%"=="HTTP 200" (
  echo   [OK] GET /health responded: HTTP 200
) else (
  echo   [WARN] GET /health did not respond yet ^(got: %HEALTH%^).
  echo   It may still be booting -- check the "Manager Server" window for errors.
)

echo.
echo [6/6] Next steps:
echo   ------------------------------------------------------------------
echo   Open the console:        http://localhost:5173
echo.
echo   You'll land on a sign-in screen. If this is a fresh database, sign
echo   up once, then promote yourself to super_admin via the Supabase
echo   SQL Editor:
echo.
echo     update public.profiles set role = 'super_admin' where email = 'you@example.com';
echo.
echo   The agent is a separate step -- this script does not start it.
echo   In the console, generate an enrollment code ("Add computer"), then
echo   run agent\install.ps1 or `dotnet run` from the agent\ folder.
echo   ------------------------------------------------------------------
echo.
echo   Stop everything later with: stop.bat
exit /b 0

REM %1 = package folder. npm writes node_modules\.package-lock.json on every
REM install; "npm ls" fails when a package from package.json is missing or old.
:deps
if exist "%ROOT%%1\node_modules\.package-lock.json" (
  pushd "%ROOT%%1"
  call npm ls --depth=0 >nul 2>nul
  if not errorlevel 1 (
    popd
    echo   [OK] %1\node_modules is up to date.
    exit /b 0
  )
  popd
)
echo   [INFO] %1\node_modules is missing or out of date -- running npm install...
pushd "%ROOT%%1"
call npm install
if errorlevel 1 (
  popd
  echo [ERROR] npm install failed in %1. See the output above.
  exit /b 1
)
popd
exit /b 0
