@echo off
REM Builds (first run only takes longer) and starts the live webcam privacy demo.
REM Extra options are passed through, e.g.  run-webcam-demo.bat --log-only
cd /d "%~dp0"
dotnet build -c Release -v q --nologo || exit /b 1
bin\Release\net8.0-windows\AegisWebcamDemo.exe %*
pause
