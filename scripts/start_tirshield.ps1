param(
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8800
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "=== TIRshield Unified Security Orchestration ===" -ForegroundColor Cyan
Write-Host "Workspace : $RepoRoot"
Write-Host "URL       : http://$HostAddress`:$Port"

$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

Write-Host "Checking local Ollama availability..." -ForegroundColor DarkGray
try {
    $null = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2
    Write-Host "[OK] Local Ollama reachable on 127.0.0.1:11434" -ForegroundColor Green
} catch {
    Write-Host "[INFO] Ollama offline - clean-room deterministic offline triage will be used automatically." -ForegroundColor Yellow
}

& $PythonExe -m tirshield.cli serve --host $HostAddress --port $Port
