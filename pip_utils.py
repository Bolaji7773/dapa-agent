"""Reliable pip invocations — always use the project venv, never bare `pip`."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent


def project_python() -> str:
    """Path to venv Python if present, else current interpreter."""
    candidates = [
        AGENT_DIR / ".venv" / "bin" / "python",
        AGENT_DIR / ".venv" / "Scripts" / "python.exe",
    ]
    for exe in candidates:
        if exe.is_file():
            return str(exe)
    return sys.executable


def pip_cmd(*args: str) -> list[str]:
    """Build: [<venv-python>, -m, pip, ...]."""
    return [project_python(), "-m", "pip", *args]


def run_pip(*args: str, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    """Run pip install (or other pip subcommand) in the project venv."""
    env = os.environ.copy()
    # Keep venv bin on PATH for any post-install scripts
    venv_bin = AGENT_DIR / ".venv" / "bin"
    if venv_bin.is_dir():
        env["PATH"] = f"{venv_bin}{os.pathsep}{env.get('PATH', '')}"
    return subprocess.run(
        pip_cmd(*args),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=str(AGENT_DIR),
    )


def ensure_pip() -> bool:
    """Bootstrap/upgrade pip in the venv. Returns True on success."""
    py = project_python()
    try:
        subprocess.run(
            [py, "-m", "ensurepip", "--upgrade"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(AGENT_DIR),
        )
    except Exception:
        pass
    r = run_pip("install", "--upgrade", "pip", "setuptools", "wheel")
    return r.returncode == 0
