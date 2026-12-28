# TIRweb Version 1.0.0 Windows PowerShell Installation Script (pure ASCII)
$ErrorActionPreference = "Stop"

Write-Host "Installing TIRweb v1.0.0 (Production)..." -ForegroundColor Cyan
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# Optional external scanner: ProjectDiscovery nuclei (used by nuclei_bola, nuclei_exposures, nuclei_ssrf, etc.)
if (-not (Get-Command nuclei -ErrorAction SilentlyContinue)) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Installing ProjectDiscovery nuclei via winget..." -ForegroundColor Cyan
        winget install -e --id ProjectDiscovery.Nuclei --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -eq 0 -and (Get-Command nuclei -ErrorAction SilentlyContinue)) {
            nuclei -update-templates
        }
    } else {
        Write-Host "[INFO] winget not found. Install 'nuclei' manually from https://github.com/projectdiscovery/nuclei/releases" -ForegroundColor Yellow
    }
} else {
    Write-Host "[OK] nuclei already installed." -ForegroundColor Green
}

Write-Host "[INFO] Note: 'testssl.sh' requires Bash/OpenSSL (use Docker or WSL2 on Windows). Built-in Python httpx_tls checks run natively." -ForegroundColor Yellow

tirweb version
tirweb doctor
tirweb validate --checklist rules/tirweb_checklist_v1.yaml
tirweb validate --checklist rules/tirweb_api_v1.yaml
Write-Host "TIRweb v1.0.0 installation complete." -ForegroundColor Green
