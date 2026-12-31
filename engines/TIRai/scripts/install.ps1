<#
.SYNOPSIS
  Reproducible Windows installer for TIRai v1.0.0.
.PARAMETER WithEngines
  Also install isolated Garak (.venvs/garak), PyRIT (.venvs/pyrit), and Promptfoo (engines/promptfoo).
#>
param(
    [switch]$WithEngines
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "==> Setting up TIRai v1.0.0 core environment..." -ForegroundColor Cyan
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11+ is required on PATH."
}

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}

$CorePython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
& $CorePython -m pip install --upgrade pip
& $CorePython -m pip install -e ".[security,api,reporting,dev]"

if ($WithEngines) {
    Write-Host "==> Setting up isolated engine runtimes (Garak, PyRIT, Promptfoo)..." -ForegroundColor Cyan
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        throw "uv is required for isolated Python 3.12 engine environments."
    }
    uv python install 3.12

    if (-not (Test-Path ".venvs\garak")) {
        uv venv .venvs\garak --python 3.12
    }
    uv pip install --python .venvs\garak\Scripts\python.exe -r engines\garak\requirements.lock

    if (-not (Test-Path ".venvs\pyrit")) {
        uv venv .venvs\pyrit --python 3.12
    }
    uv pip install --python .venvs\pyrit\Scripts\python.exe -r engines\pyrit\requirements.lock

    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "Node.js / npm is required for the isolated Promptfoo runtime."
    }
    npm ci --prefix engines\promptfoo --no-audit --no-fund
}

Write-Host "==> Initializing database schema and exporting JSON Schemas..." -ForegroundColor Cyan
$env:PYTHONPATH = "src"
& $CorePython -m tirai export-schemas
& $CorePython -m tirai init-db
& $CorePython scripts\verify_install.py

Write-Host "==> TIRai v1.0.0 installation complete." -ForegroundColor Green
