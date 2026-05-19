#!/usr/bin/env bash
# Repair pip in the DAPA project venv (run from WSL)
set -euo pipefail
cd "$(dirname "$0")"

echo "=== DAPA pip repair ==="

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found. Install: sudo apt install python3 python3-venv python3-pip -y"
  exit 1
fi

if [ ! -d ".venv" ]; then
  echo "Creating .venv ..."
  python3 -m venv .venv
fi

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "ERROR: $PY missing — delete .venv and re-run this script"
  exit 1
fi

echo "Bootstrapping pip ..."
"$PY" -m ensurepip --upgrade 2>/dev/null || true
"$PY" -m pip install --upgrade pip setuptools wheel

echo "Installing project requirements ..."
"$PY" -m pip install -r requirements.txt

echo ""
"$PY" -m pip --version
echo "=== pip OK — use: .venv/bin/python -m pip install <pkg> ==="
