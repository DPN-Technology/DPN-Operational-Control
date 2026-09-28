
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot
& .\.venv\Scripts\python.exe windows_service.py stop
Start-Sleep -Seconds 2
& .\.venv\Scripts\python.exe windows_service.py remove
