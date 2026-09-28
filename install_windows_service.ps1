
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Control Server dependency installation failed" }
& .\.venv\Scripts\python.exe windows_service.py --startup auto install
if ($LASTEXITCODE -ne 0) { throw "Control Server service installation failed" }
& .\.venv\Scripts\python.exe windows_service.py start
if ($LASTEXITCODE -ne 0) { throw "Control Server service failed to start" }
Write-Host "DPN Operational Control background service installed and started." -ForegroundColor Green
