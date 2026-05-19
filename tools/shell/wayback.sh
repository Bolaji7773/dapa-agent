#!/usr/bin/env bash
# wayback.sh <domain>
DOMAIN="${1:?usage: wayback.sh <domain>}"

if command -v waybackurls &>/dev/null; then
  echo "=== Wayback URLs for $DOMAIN ==="
  echo "$DOMAIN" | waybackurls 2>/dev/null | grep -v "\.png\|\.jpg\|\.css\|\.woff" | head -100
elif command -v gau &>/dev/null; then
  echo "$DOMAIN" | gau 2>/dev/null | head -100
else
  # Fallback: Wayback CDX API
  echo "=== Wayback CDX API ==="
  curl -s "http://web.archive.org/cdx/search/cdx?url=*.$DOMAIN/*&output=text&fl=original&collapse=urlkey&limit=100" 2>/dev/null | head -100
fi