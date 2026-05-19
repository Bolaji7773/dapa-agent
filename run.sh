#!/usr/bin/env bash
# Run DAPA from WSL/Linux (uses project venv)
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi

# Never call bare `pip` — use venv python -m pip (fixes broken pip shims on /mnt/c)
if ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  echo "Repairing pip..."
  bash fix_pip.sh
fi

.venv/bin/python -m pip install -q -r requirements.txt 2>/dev/null || bash fix_pip.sh

exec .venv/bin/python bot.py
