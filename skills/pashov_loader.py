"""
Pashov Audit Group skills — clone on startup, load into contract audit context.
Repo: https://github.com/pashov/skills.git
"""

from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

log = logging.getLogger("dapa.pashov")

SKILLS_PATH = os.path.expanduser(os.getenv("DAPA_PASHOV_SKILLS_PATH", "~/.dapa/skills"))
PASHOV_REPO_URL = os.getenv(
    "PASHOV_SKILLS_REPO",
    "https://github.com/pashov/skills.git",
)
SKILL_SUBDIR = os.getenv("PASHOV_SKILL_SUBDIR", "solidity-auditor")
MAX_SKILL_CHARS = int(os.getenv("PASHOV_SKILLS_MAX_CHARS", "8000"))
GIT_TIMEOUT = int(os.getenv("PASHOV_SKILLS_GIT_TIMEOUT", "180"))


def clone_skills() -> bool:
    """
    Clone Pashov skills repo to ~/.dapa/skills, or git pull if present.
    Returns True on success (or already up to date).
    """
    if not shutil_which("git"):
        log.warning("git not on PATH — skipping Pashov skills clone")
        return False

    parent = os.path.dirname(SKILLS_PATH) or os.path.expanduser("~/.dapa")
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as exc:
        log.warning("Cannot create %s: %s", parent, exc)
        return False

    try:
        if not os.path.isdir(os.path.join(SKILLS_PATH, ".git")):
            if os.path.exists(SKILLS_PATH) and not os.listdir(SKILLS_PATH):
                os.rmdir(SKILLS_PATH)
            log.info("Cloning Pashov skills → %s", SKILLS_PATH)
            result = subprocess.run(
                ["git", "clone", "--depth", "1", PASHOV_REPO_URL, SKILLS_PATH],
                capture_output=True,
                text=True,
                timeout=GIT_TIMEOUT,
            )
        else:
            log.info("Updating Pashov skills at %s", SKILLS_PATH)
            result = subprocess.run(
                ["git", "-C", SKILLS_PATH, "pull", "--ff-only"],
                capture_output=True,
                text=True,
                timeout=GIT_TIMEOUT,
            )

        if result.returncode != 0:
            err = (result.stderr or result.stdout or "unknown")[:400]
            log.warning("Pashov skills git failed: %s", err)
            return False

        log.info("Pashov skills ready at %s", SKILLS_PATH)
        return True
    except subprocess.TimeoutExpired:
        log.warning("Pashov skills clone/pull timed out after %ss", GIT_TIMEOUT)
        return False
    except Exception as exc:
        log.warning("Pashov skills clone failed: %s", exc)
        return False


def shutil_which(cmd: str) -> str | None:
    import shutil
    return shutil.which(cmd)


def _read_md_files(directory: str) -> str:
    """Concatenate all .md files under directory (sorted)."""
    root = Path(directory)
    if not root.is_dir():
        return ""

    parts: list[str] = []
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv"}

    for path in sorted(root.rglob("*.md")):
        if any(p in skip_dirs for p in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if text:
            rel = path.relative_to(root)
            parts.append(f"## {rel}\n\n{text}")

    return "\n\n".join(parts)


def load_pashov_skills() -> str:
    """
    Load Pashov solidity-auditor markdown skills into a single context block.
    Falls back to any .md under SKILLS_PATH if solidity-auditor/ is missing.
    """
    primary = os.path.join(SKILLS_PATH, SKILL_SUBDIR)
    content = ""

    if os.path.isdir(primary):
        content = _read_md_files(primary)
    elif os.path.isdir(SKILLS_PATH):
        content = _read_md_files(SKILLS_PATH)

    if not content:
        log.debug("No Pashov skill markdown at %s", SKILLS_PATH)
        return ""

    return content[:MAX_SKILL_CHARS]


def build_contract_audit_system(*, include_local_toolkit: bool = True) -> str:
    """Full system prompt for contract skill audits (Pashov + DAPA methodology)."""
    pashov_context = load_pashov_skills()
    local_block = ""
    if include_local_toolkit:
        try:
            from skills.smart_contract_skills import build_skills_context_block

            local_block = build_skills_context_block()[:4500]
        except Exception:
            pass

    pashov_section = (
        pashov_context
        if pashov_context
        else "(Pashov skills not loaded — run bot startup to clone ~/.dapa/skills)"
    )

    return f"""You are DAPA, an autonomous smart contract auditor.

## 7-layer audit architecture
1. Static pattern matching — grep, Slither, semgrep
2. Semantic analysis — access control, signatures, state machines
3. Economic simulation — flash loans, liquidation, governance economics
4. Differential testing — NatSpec/README vs implementation
5. Historical exploit matching — known DeFi/NFT/bridge hack patterns
6. LLM reasoning — invariants, role graphs, upgrade safety
7. Confidence scoring — validator + judge (handled after your output)

You follow the Pashov Audit Group methodology:
{pashov_section}

---
DAPA vulnerability-class checklist (hunt each systematically by layer):
{local_block or "(see smart_contract_skills.py)"}

Cover all major categories: access control, token accounting, oracle, upgradeability,
signatures, DeFi economics, liquidation, governance, NFT, cross-chain, randomness, DoS,
precision/decimals, state machines, emergency controls.

Apply this methodology systematically to every contract you audit.
Hunt each vulnerability class one by one. Never skip a class. Never fabricate.
Only report issues supported by grep, Slither, or source excerpts provided.
If nothing found for a class, respond with exactly: CLEAN"""


def skills_available() -> bool:
    return bool(load_pashov_skills()) or os.path.isdir(
        os.path.join(SKILLS_PATH, ".git"),
    )
