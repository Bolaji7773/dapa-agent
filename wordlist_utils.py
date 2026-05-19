"""Download and cache DAPA wordlists."""

from __future__ import annotations

import logging
import os
import urllib.request
from pathlib import Path

log = logging.getLogger("dapa.wordlists")

DAPA_WORDLISTS = Path(os.path.expanduser("~/.dapa/wordlists"))
API_ENDPOINTS_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
    "Discovery/Web-Content/api/api-endpoints.txt"
)
API_ENDPOINTS_FILE = DAPA_WORDLISTS / "api-endpoints.txt"
MIN_WORDLIST_LINES = 20


def ensure_api_wordlist() -> str:
    """Ensure API ffuf wordlist exists; return path."""
    DAPA_WORDLISTS.mkdir(parents=True, exist_ok=True)
    if API_ENDPOINTS_FILE.is_file():
        lines = API_ENDPOINTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        if len([ln for ln in lines if ln.strip() and not ln.startswith("#")]) >= MIN_WORDLIST_LINES:
            return str(API_ENDPOINTS_FILE)

    log.info("Downloading API endpoints wordlist → %s", API_ENDPOINTS_FILE)
    try:
        urllib.request.urlretrieve(API_ENDPOINTS_URL, API_ENDPOINTS_FILE)
    except Exception as exc:
        log.warning("API wordlist download failed: %s", exc)
        fallback = DAPA_WORDLISTS / "api-endpoints-fallback.txt"
        fallback.write_text(
            "\n".join([
                "api", "v1", "v2", "graphql", "swagger", "openapi",
                "health", "status", "users", "auth", "login", "admin",
                "docs", "metrics", "webhook", "callback", "internal",
            ]),
            encoding="utf-8",
        )
        return str(fallback)

    return str(API_ENDPOINTS_FILE)
