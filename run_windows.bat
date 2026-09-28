@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\.dpn_runtime_v0130 (
  call start_desktop_windows.bat
  exit /b %errorlevel%
)
call .venv\Scripts\activate.bat
python desktop.py
pause
