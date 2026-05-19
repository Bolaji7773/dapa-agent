#!/usr/bin/env bash
# Install Slither, Semgrep, and optional Foundry for DAPA (WSL/Linux)
set -e
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "Creating .venv..."
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi

echo "=== Installing Python security tools ==="
.venv/bin/pip install slither-analyzer semgrep mythril panoramix-decompiler

echo "=== Verifying mythril ==="
.venv/bin/myth version || echo "myth not on PATH yet"

echo "=== Verifying ==="
.venv/bin/slither --version || echo "slither: run may need solc — install with: .venv/bin/solc-select install 0.8.20"
.venv/bin/semgrep --version

if command -v forge >/dev/null 2>&1; then
  echo "Foundry already installed: $(forge --version)"
else
  echo ""
  echo "=== Foundry (optional, for PoC testing) ==="
  read -r -p "Install Foundry now? [y/N] " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    curl -L https://foundry.paradigm.xyz | bash
  echo "Then run: source ~/.bashrc && foundryup"
  fi
fi

echo ""
echo "Done. Run the bot with: ./run.sh"
echo "Tools are in: $(pwd)/.venv/bin"
