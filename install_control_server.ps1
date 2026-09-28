
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
Write-Host "DPN Operational Control - Control Server Installer" -ForegroundColor Red
if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Control Server dependency installation failed" }
$desktop = Join-Path $PSScriptRoot "start_desktop_windows.bat"
$startup = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\DPN Operational Control.lnk"
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($startup)
$sc.TargetPath = $desktop
$sc.WorkingDirectory = $PSScriptRoot
$sc.Description = "DPN Operational Control v0.13.0 - DPN Control Server"
$sc.Save()
Write-Host "Installed. Launch from Start Menu: DPN Operational Control" -ForegroundColor Green
