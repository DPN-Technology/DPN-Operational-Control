$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot
if (Test-Path ".venv\Scripts\python.exe") {
  & .\.venv\Scripts\python.exe .\windows_agent_service.py stop
  Start-Sleep -Seconds 2
  & .\.venv\Scripts\python.exe .\windows_agent_service.py remove
}
Write-Host "DPN Operational Agent Windows Service removal requested." -ForegroundColor Yellow
