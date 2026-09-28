$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw "Build dependency installation failed" }
Remove-Item -Recurse -Force build,dist -ErrorAction SilentlyContinue
& .\.venv\Scripts\pyinstaller.exe --noconfirm --clean --windowed --name "DPN Operational Control" `
  --hidden-import "app.main" `
  --collect-all fastapi `
  --collect-all uvicorn `
  --collect-all psutil `
  --collect-all webview `
  --add-data "app\static;app\static" `
  desktop.py
if ($LASTEXITCODE -ne 0) { throw "Control Server executable build failed" }
Write-Host "Build complete: dist\DPN Operational Control\DPN Operational Control.exe" -ForegroundColor Green
Write-Host "Runtime data will be stored under ProgramData\DPN Technology\Operational Control." -ForegroundColor DarkGray
