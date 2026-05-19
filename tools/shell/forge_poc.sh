#!/usr/bin/env bash
# forge_poc.sh
# Writes a PoC test to /tmp/poc_test.sol and runs it with forge
# Usage: forge_poc.sh (reads PoC from stdin or $1)

POC_DIR="/tmp/dapa-poc"
mkdir -p "$POC_DIR/test" "$POC_DIR/src"

if [ ! -f "$POC_DIR/foundry.toml" ]; then
  cat > "$POC_DIR/foundry.toml" << 'EOF'
[profile.default]
src = "src"
out = "out"
test = "test"
libs = ["lib"]
EOF
  cd "$POC_DIR" && forge install foundry-rs/forge-std --no-commit 2>/dev/null || true
fi

# Write the PoC
cat > "$POC_DIR/test/Exploit.t.sol" << 'SOLIDITY'
// PoC written by DAPA
SOLIDITY

if command -v forge &>/dev/null; then
  cd "$POC_DIR" && forge test --match-test test_exploit -vvvv 2>&1 | tail -30
else
  echo "[SKIP] Foundry not installed. Run: curl -L https://foundry.paradigm.xyz | bash"
fi