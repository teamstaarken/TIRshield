param(
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8010
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$CloudDir = Join-Path $RepoRoot "TIRcloud"
$PythonExe = Join-Path $CloudDir ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] TIRcloud .venv not found at $PythonExe" -ForegroundColor Red
    Write-Host "See README.md 'Engine Virtual Environment Setup' for install commands." -ForegroundColor Yellow
    exit 1
}

if (-not $env:READ_ONLY_MODE) {
    $env:READ_ONLY_MODE = "true"
}
if (-not $env:DATABASE_URL) {
    $env:DATABASE_URL = "sqlite:///./tircloud_dev.db"
}
$env:PYTHONPATH = $CloudDir

Write-Host "=== TIRcloud API Service ===" -ForegroundColor Cyan
Write-Host "URL       : http://$HostAddress`:$Port"
Write-Host "Read-Only : $env:READ_ONLY_MODE"
Write-Host "Database  : $env:DATABASE_URL"

Set-Location $CloudDir
& $PythonExe -m uvicorn backend.app.main:app --host $HostAddress --port $Port
