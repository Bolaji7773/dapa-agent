"""Repository inspection helpers."""

from __future__ import annotations

import os
from pathlib import Path


def repo_has_solidity(repo_path: str | None) -> bool:
    """True if repo contains .sol files (excluding heavy vendor dirs)."""
    if not repo_path or not os.path.isdir(repo_path):
        return False
    skip = {"node_modules", "lib", "out", "cache", "artifacts", ".git"}
    root = Path(repo_path)
    for path in root.rglob("*.sol"):
        if any(p in skip for p in path.parts):
            continue
        return True
    return False


def repo_primary_language_hint(repo_path: str | None) -> str:
    """Rough primary language for routing."""
    if not repo_path or not os.path.isdir(repo_path):
        return "unknown"
    if repo_has_solidity(repo_path):
        return "solidity"
    root = Path(repo_path)
    counts = {"js": 0, "ts": 0, "py": 0, "go": 0, "rs": 0}
    for ext, key in ((".js", "js"), (".ts", "ts"), (".py", "py"), (".go", "go"), (".rs", "rs")):
        counts[key] = len(list(root.rglob(f"*{ext}")))[:500]
    best = max(counts, key=counts.get)
    return best if counts[best] > 0 else "unknown"
