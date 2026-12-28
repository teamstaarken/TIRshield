#!/usr/bin/env bash
# TIRweb Version 1.0.0 Linux / macOS Installation Script
set -euo pipefail

echo "Installing TIRweb v1.0.0 (Production)..."
python3 -m venv .venv
# shellcheck source=/dev/null
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

tirweb version
tirweb doctor
tirweb validate --checklist rules/tirweb_checklist_v1.yaml
tirweb validate --checklist rules/tirweb_api_v1.yaml
echo "TIRweb v1.0.0 installation complete."
