@echo off
setlocal
cd /d "%~dp0"
title DPN Operational Control v0.13.0
if not exist .venv\.dpn_runtime_v0130 goto SETUP
start "DPN Operational Control" .venv\Scripts\pythonw.exe desktop.py
exit /b 0

:SETUP
echo [DPN] Preparing Control Server desktop runtime...
if not exist .venv (
  py -3 -m venv .venv || python -m venv .venv
)
if not exist .venv\Scripts\python.exe (
  echo [DPN] Python runtime creation failed.
  pause
  exit /b 1
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo [DPN] Runtime installation failed.
  pause
  exit /b 1
)
echo v0.13.0>.venv\.dpn_runtime_v0130
start "DPN Operational Control" .venv\Scripts\pythonw.exe desktop.py
exit /b 0
