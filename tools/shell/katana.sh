#!/usr/bin/env bash
# katana.sh <domain>
DOMAIN="${1:?usage: katana.sh <domain>}"
TARGET="${DOMAIN#http*://}"
TARGET="https://${TARGET#www.}"

if command -v katana &>/dev/null; then
  katana -u "$TARGET" -depth 3 -silent -jc 2>/dev/null | head -200
elif command -v gospider &>/dev/null; then
  gospider -s "$TARGET" -d 2 -q 2>/dev/null | head -200
else
  echo "[SKIP] katana not installed. Run: go install github.com/projectdiscovery/katana/cmd/katana@latest"
fi