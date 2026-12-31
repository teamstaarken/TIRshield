#!/usr/bin/env bash
set -euo pipefail

WITH_ENGINES=0
if [[ "${1:-}" == "--with-engines" ]]; then
  WITH_ENGINES=1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "==> Setting up TIRai v1.0.0 core environment..."
command -v python3 >/dev/null 2>&1 || { echo "Python 3.11+ is required." >&2; exit 1; }

if [[ ! -d ".venv" ]]; then
  python3 -m venv .venv
fi

CORE_PY="$REPO_ROOT/.venv/bin/python"
"$CORE_PY" -m pip install --upgrade pip
"$CORE_PY" -m pip install -e ".[security,api,reporting,dev]"

if [[ "$WITH_ENGINES" -eq 1 ]]; then
  echo "==> Setting up isolated engine runtimes (Garak, PyRIT, Promptfoo)..."
  command -v uv >/dev/null 2>&1 || { echo "uv is required for isolated Python 3.12 venvs." >&2; exit 1; }
  uv python install 3.12

  [[ -d ".venvs/garak" ]] || uv venv .venvs/garak --python 3.12
  uv pip install --python .venvs/garak/bin/python -r engines/garak/requirements.lock

  [[ -d ".venvs/pyrit" ]] || uv venv .venvs/pyrit --python 3.12
  uv pip install --python .venvs/pyrit/bin/python -r engines/pyrit/requirements.lock

  command -v npm >/dev/null 2>&1 || { echo "Node.js / npm is required for Promptfoo." >&2; exit 1; }
  npm ci --prefix engines/promptfoo --no-audit --no-fund
fi

echo "==> Initializing database schema and exporting JSON Schemas..."
PYTHONPATH=src "$CORE_PY" -m tirai export-schemas
PYTHONPATH=src "$CORE_PY" -m tirai init-db
PYTHONPATH=src "$CORE_PY" scripts/verify_install.py

echo "==> TIRai v1.0.0 installation complete."
