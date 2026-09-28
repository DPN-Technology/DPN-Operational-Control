$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install psutil pyinstaller
if ($LASTEXITCODE -ne 0) { throw "Agent build dependency installation failed" }
& .\.venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --name "DPN Operational Agent" dpn_agent.py
if ($LASTEXITCODE -ne 0) { throw "Agent executable build failed" }
Write-Host "Agent build complete: dist\DPN Operational Agent.exe" -ForegroundColor Green
