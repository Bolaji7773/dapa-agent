"""
GitHub clone + project-type detection + automated tool runs for repo audits.
"""

from __future__ import annotations

import logging
import os
import shlex
import shutil
from enum import Enum

import monitor
from path_utils import slither_path
from tool_runner import (
    run_shell,
    run_solidity_audit_pipeline,
    semgrep_command,
    _format_result,
)


def _monitor_stream() -> bool:
    return monitor.is_enabled()

log = logging.getLogger(__name__)

DAPA_REPO_DIR = os.getenv("DAPA_REPO_DIR", "/tmp/dapa-target")
CLONE_TIMEOUT = int(os.getenv("GIT_CLONE_TIMEOUT", "300"))


class ProjectType(str, Enum):
    FOUNDRY = "foundry"
    HARDHAT = "hardhat"
    RUST = "rust"
    JAVASCRIPT = "javascript"
    UNKNOWN = "unknown"


def normalize_github_url(url: str) -> str:
    u = url.strip().rstrip("/")
    if u.endswith(".git"):
        return u
    if "github.com" in u and u.count("/") >= 4:
        return u + ".git"
    return u


async def clone_repo(url: str, dest: str | None = None) -> tuple[bool, str]:
    """Clone repository into dest (default /tmp/dapa-target/)."""
    target_dir = dest or DAPA_REPO_DIR
    repo_url = normalize_github_url(url)

    if not shutil.which("git"):
        return False, "git not installed — run bot startup or: sudo apt install git -y"

    if os.path.exists(target_dir):
        try:
            shutil.rmtree(target_dir)
        except Exception as exc:
            log.warning("Could not remove old clone dir: %s", exc)

    os.makedirs(os.path.dirname(target_dir) or "/", exist_ok=True)
    cmd = f"git clone --depth 1 {_shell_quote(repo_url)} {_shell_quote(target_dir)}"
    result = await run_shell(cmd, timeout=CLONE_TIMEOUT)

    out = (result.get("output") or "") + (result.get("error") or "")
    if result.get("exit_code") == 0 and os.path.isdir(target_dir):
        return True, f"Cloned to {target_dir}"

    return False, out[:800] or f"git clone failed (exit {result.get('exit_code')})"


def detect_project_type(repo_path: str) -> ProjectType:
    """Detect project stack from root manifest files."""
    if not os.path.isdir(repo_path):
        return ProjectType.UNKNOWN

    if os.path.isfile(os.path.join(repo_path, "foundry.toml")):
        return ProjectType.FOUNDRY
    if os.path.isfile(os.path.join(repo_path, "hardhat.config.js")) or os.path.isfile(
        os.path.join(repo_path, "hardhat.config.ts")
    ):
        return ProjectType.HARDHAT
    if os.path.isfile(os.path.join(repo_path, "Cargo.toml")):
        return ProjectType.RUST
    if os.path.isfile(os.path.join(repo_path, "package.json")):
        return ProjectType.JAVASCRIPT
    return ProjectType.UNKNOWN


def _scan_root(repo_path: str) -> str:
    """Semgrep target: prefer src/, contracts/, or repo root."""
    for sub in ("src", "contracts", "contract"):
        p = os.path.join(repo_path, sub)
        if os.path.isdir(p):
            return p
    return repo_path


async def audit_cloned_repo(repo_path: str, user_id: int | None = None) -> str:
    """
    Run stack-appropriate tools on a cloned repo.
    Returns combined output for ReAct bootstrap.
    """
    ptype = detect_project_type(repo_path)
    sections: list[str] = [
        f"=== GitHub repo audit ===",
        f"Path: {repo_path}",
        f"Detected type: {ptype.value}",
    ]

    if ptype == ProjectType.FOUNDRY:
        sections.append(await _audit_foundry(repo_path))
    elif ptype == ProjectType.HARDHAT:
        sections.append(await _audit_hardhat(repo_path))
    elif ptype == ProjectType.RUST:
        sections.append(await _audit_rust(repo_path))
    elif ptype == ProjectType.JAVASCRIPT:
        sections.append(await _audit_javascript(repo_path))
    else:
        sections.append(await _audit_generic(repo_path))

    return "\n".join(sections)


async def _audit_foundry(repo_path: str) -> str:
    parts = ["\n--- Foundry / Solidity project ---"]
    stream = _monitor_stream()
    parts.append(await run_solidity_audit_pipeline(repo_path, _scan_root(repo_path), stream=stream))
    return "\n".join(parts)


async def _audit_hardhat(repo_path: str) -> str:
    parts = ["\n--- Hardhat Solidity project ---"]
    if shutil.which("npx"):
        parts.append(await _run_in_dir(repo_path, "npx hardhat compile", timeout=180))
    stream = _monitor_stream()
    parts.append(await run_solidity_audit_pipeline(repo_path, _scan_root(repo_path), stream=stream))
    return "\n".join(parts)


async def _audit_rust(repo_path: str) -> str:
    parts = ["\n--- Rust project ---"]
    if shutil.which("cargo"):
        parts.append(await _run_in_dir(repo_path, "cargo audit", timeout=120))
        parts.append(await _run_in_dir(repo_path, "cargo build", timeout=300))
    else:
        parts.append("[SKIP] cargo not on PATH")
    scan = os.path.join(repo_path, "src")
    if not os.path.isdir(scan):
        scan = repo_path
    parts.append(await _run_semgrep(repo_path, scan))
    return "\n".join(parts)


async def _audit_javascript(repo_path: str) -> str:
    parts = ["\n--- JavaScript / Node project ---"]
    if shutil.which("npm") and os.path.isfile(os.path.join(repo_path, "package-lock.json")):
        parts.append(await _run_in_dir(repo_path, "npm audit --audit-level=moderate", timeout=120))
    elif shutil.which("npm"):
        parts.append("[SKIP] npm audit — no package-lock.json")
    parts.append(await _run_semgrep(repo_path, repo_path))
    return "\n".join(parts)


async def _audit_generic(repo_path: str) -> str:
    parts = ["\n--- Unknown project type — generic scan ---"]
    stream = _monitor_stream()
    if os.path.isfile(os.path.join(repo_path, "foundry.toml")):
        parts.append(await run_solidity_audit_pipeline(repo_path, _scan_root(repo_path), stream=stream))
    else:
        parts.append(await _run_semgrep(repo_path, repo_path))
        if os.path.isdir(slither_path(repo_path)):
            from tool_runner import run_slither_resilient
            parts.append(
                await run_slither_resilient(repo_path, slither_path(repo_path), stream=stream)
            )
    return "\n".join(parts)


async def _run_semgrep(repo_path: str, scan_path: str) -> str:
    cmd = semgrep_command(scan_path)
    wrapped = f"cd {_shell_quote(repo_path)} && {cmd}" if repo_path else cmd
    result = await run_shell(
        wrapped,
        timeout=180,
        stream=_monitor_stream(),
        stream_label="semgrep",
    )
    return f"\n$ {cmd}\n{_format_result(result, 'semgrep')}"


async def _run_in_dir(repo_path: str, command: str, timeout: int = 120) -> str:
    wrapped = f"cd {_shell_quote(repo_path)} && {command}"
    result = await run_shell(wrapped, timeout=timeout)
    out = (result.get("output") or "").strip()
    err = (result.get("error") or "").strip()
    header = f"\n$ {command}\n"
    if out:
        text = out[:3000]
    elif err:
        text = f"[stderr] {err[:500]}"
    else:
        text = f"[exit {result.get('exit_code')}] (no output)"
    return header + text


def cleanup_repo(path: str | None = None) -> str:
    """Remove cloned repo directory."""
    target = path or DAPA_REPO_DIR
    if not os.path.exists(target):
        return f"[OK] Nothing to clean at {target}"
    try:
        shutil.rmtree(target)
        return f"[OK] Removed {target}"
    except Exception as exc:
        return f"[WARN] Cleanup failed: {exc}"


def _shell_quote(value: str) -> str:
    return shlex.quote(str(value))
