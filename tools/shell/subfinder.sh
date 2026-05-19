#!/usr/bin/env bash
# subfinder.sh <domain>
# Runs subfinder then probes with httpx
DOMAIN="${1:?usage: subfinder.sh <domain>}"

if ! command -v subfinder &>/dev/null; then
  echo "[SKIP] subfinder not installed. Run: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  exit 0
fi

echo "=== Subdomains for $DOMAIN ==="
SUBS=$(subfinder -d "$DOMAIN" -silent 2>/dev/null)
echo "$SUBS"

if command -v httpx &>/dev/null; then
  echo ""
  echo "=== Live hosts ==="
  echo "$SUBS" | httpx -silent -status-code -title -tech-detect 2>/dev/null | head -50
fi