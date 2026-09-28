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
  Write-Host "Created $configPath. Configure its server URL and enrollment token, then rerun this installer." -ForegroundColor Yellow
  exit 1
}
& icacls.exe $configPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to secure the agent configuration" }

if (-not (Test-Path ".venv")) { py -3 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install psutil pywin32
if ($LASTEXITCODE -ne 0) { throw "Agent dependency installation failed" }
& .\.venv\Scripts\python.exe .\windows_agent_service.py --startup auto install
if ($LASTEXITCODE -ne 0) { throw "Agent service installation failed" }
& .\.venv\Scripts\python.exe .\windows_agent_service.py start
if ($LASTEXITCODE -ne 0) { throw "Agent service failed to start" }
Write-Host "DPN Operational Agent Windows Service installed and started." -ForegroundColor Green
