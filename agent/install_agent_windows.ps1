$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$configDir = Join-Path $env:ProgramData "DPN Technology\Operational Agent"
$configPath = Join-Path $configDir "agent_config.json"
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
& icacls.exe $configDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to secure the agent configuration directory" }
if (-not (Test-Path $configPath)) {
  $source = if (Test-Path "agent_config.json") { "agent_config.json" } else { "agent_config.example.json" }
  Copy-Item $source $configPath
  Write-Host "Created $configPath. Configure its Control Server URL and one-time enrollment token before starting the agent." -ForegroundColor Yellow
}
& icacls.exe $configPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to secure the agent configuration" }
if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install psutil
if ($LASTEXITCODE -ne 0) { throw "Agent dependency installation failed" }
Write-Host "DPN Operational Agent runtime installed. Validate interactively, then run install_agent_service.ps1 as Administrator for always-on service mode." -ForegroundColor Green
