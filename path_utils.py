"""Detect local folder paths in user messages."""

from __future__ import annotations

import os
import re

# WSL / Linux / Windows absolute paths
PATH_RE = re.compile(
    r"("
    r"/mnt/[\w./\-]+"
    r"|C:\\[\w\\./\-]+"
    r"|/[A-Za-z][\w./\-]*"
    r")",
    re.IGNORECASE,
)


def extract_local_path(text: str) -> str | None:
    """Return first valid existing directory path in message, or best candidate."""
    if not text:
        return None

    candidates: list[str] = []
    for m in PATH_RE.finditer(text):
        raw = m.group(1).strip().rstrip(".,;)")
        path = os.path.normpath(raw.replace("\\", "/"))
        if os.path.isdir(path):
            return path
        candidates.append(path)

    return candidates[0] if candidates else None


def slither_path(local_path: str) -> str:
    """Prefer src/ subfolder for Slither."""
    src = os.path.join(local_path, "src")
    return src if os.path.isdir(src) else local_path
