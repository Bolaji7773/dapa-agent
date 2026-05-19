"""
Smart tool checker and installer — runs on bot startup.
Skips tools already on PATH; never reinstalls existing binaries.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from pip_utils import pip_cmd, project_python, run_pip
from skills.pashov_loader import clone_skills

TOOLS = {
    "go": {
        "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
        "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
        "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
        "hakrawler": "go install github.com/hakluke/hakrawler@latest",
        "assetfinder": "go install github.com/tomnomnom/assetfinder@latest",
        "amass": "go install github.com/owasp-amass/amass/v4/...@master",
    },
    "cargo": {
        "feroxbuster": "cargo install feroxbuster",
        "rustscan": "cargo install rustscan",
    },
    "pip": {
        "slither": "pip install slither-analyzer",
        "semgrep": "pip install semgrep",
        "mythril": "pip install mythril",
        "panoramix-decompiler": "pip install panoramix-decompiler",
        "solc-select": "pip install solc-select",
        "sqlmap": "pip install sqlmap",
        "playwright": "pip install playwright",
    },
}

# pip key → CLI binary on PATH (or special check)
PIP_BINARIES = {
    "slither": "slither",
    "semgrep": "semgrep",
    "mythril": "myth",
    "panoramix-decompiler": "panoramix",
    "solc-select": "solc-select",
    "sqlmap": "sqlmap",
}

OPTIONAL_TOOLS = ("echidna", "gitleaks", "trivy")

PATH_LINES = (
    'export PATH="$PATH:$HOME/go/bin"',
    'export PATH="$PATH:$HOME/.cargo/bin"',
)

BYTECODE_TMP = "/tmp/target.bin"

# System packages (apt on Linux)
SYSTEM_TOOLS = {
    "git": {
        "check": ["git", "--version"],
        "install_linux": "sudo apt install git -y",
    },
}


def ensure_path() -> None:
    """Extend process PATH with venv, Go, and Cargo bins (works on Windows + Unix)."""
    home = Path.home()
    agent_dir = Path(__file__).resolve().parent
    extra = [
        agent_dir / ".venv" / "bin",
        agent_dir / ".venv" / "Scripts",
        home / "go" / "bin",
        home / ".cargo" / "bin",
        home / ".foundry" / "bin",
    ]
    path = os.environ.get("PATH", "")
    parts = path.split(os.pathsep) if path else []
    for directory in extra:
        if directory.exists():
            s = str(directory)
            if s not in parts:
                parts.append(s)
    os.environ["PATH"] = os.pathsep.join(parts)
    _maybe_append_shell_path()


def _maybe_append_shell_path() -> None:
    if sys.platform == "win32":
        return
    bashrc = Path.home() / ".bashrc"
    try:
        existing = bashrc.read_text(encoding="utf-8") if bashrc.exists() else ""
    except OSError:
        return
    if "# DAPA agent paths" in existing:
        return
    block = "\n# DAPA agent paths\n" + "\n".join(PATH_LINES) + "\n"
    try:
        with open(bashrc, "a", encoding="utf-8") as f:
            f.write(block)
        print(f"[PATH] Appended PATH entries to {bashrc}")
    except OSError as exc:
        print(f"[PATH] Could not update .bashrc: {exc}")


def _playwright_available() -> bool:
    try:
        r = subprocess.run(
            [project_python(), "-c", "import playwright"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def _install_playwright() -> bool:
    if not _run_install("pip install playwright", "pip"):
        return False
    py = project_python()
    try:
        r = subprocess.run(
            [py, "-m", "playwright", "install", "chromium"],
            capture_output=True,
            text=True,
            timeout=600,
        )
        return r.returncode == 0
    except Exception:
        return False


def _install_gitleaks() -> bool:
    """Install gitleaks v8.18.0 linux x64 to /usr/local/bin or ~/.local/bin."""
    if shutil.which("gitleaks"):
        return True
    if sys.platform == "win32":
        print("[SKIP] gitleaks — install manually on Windows")
        return False
    try:
        import urllib.request

        url = (
            "https://github.com/gitleaks/gitleaks/releases/download/v8.18.0/"
            "gitleaks_8.18.0_linux_x64.tar.gz"
        )
        dest = Path("/tmp/gitleaks_dl")
        dest.mkdir(parents=True, exist_ok=True)
        archive = dest / "gitleaks.tar.gz"
        urllib.request.urlretrieve(url, archive)
        subprocess.run(
            f"tar -xzf {archive} -C {dest}",
            shell=True,
            check=False,
            timeout=120,
        )
        binary = None
        for p in dest.rglob("gitleaks"):
            if p.is_file():
                binary = p
                break
        if not binary:
            print("[WARN] gitleaks — binary not found in archive")
            return False
        for target in (Path("/usr/local/bin/gitleaks"), Path.home() / ".local/bin/gitleaks"):
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(binary, target)
                subprocess.run(["chmod", "+x", str(target)], check=False)
                ensure_path()
                if shutil.which("gitleaks"):
                    return True
            except Exception:
                continue
        return shutil.which("gitleaks") is not None
    except Exception as exc:
        print(f"[WARN] gitleaks install failed: {exc}")
        return False


def _install_trivy() -> bool:
    """Install trivy via official install script."""
    if shutil.which("trivy"):
        return True
    if sys.platform == "win32":
        print("[SKIP] trivy — install manually on Windows")
        return False
    try:
        local_bin = Path.home() / ".local/bin"
        local_bin.mkdir(parents=True, exist_ok=True)
        cmd = (
            f"curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/"
            f"contrib/install.sh | sh -s -- -b {local_bin}"
        )
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
        ensure_path()
        if r.returncode == 0 and shutil.which("trivy"):
            return True
        print(f"[WARN] trivy install script failed: {(r.stderr or r.stdout)[:200]}")
        return shutil.which("trivy") is not None
    except Exception as exc:
        print(f"[WARN] trivy install failed: {exc}")
        return False


def _install_echidna() -> bool:
    """Download latest echidna release binary to /usr/local/bin/echidna (Linux)."""
    if sys.platform == "win32":
        print("[SKIP] echidna — install manually on Windows")
        return shutil.which("echidna") is not None
    if shutil.which("echidna"):
        return True
    try:
        import json
        import urllib.request

        api = "https://api.github.com/repos/crytic/echidna/releases/latest"
        with urllib.request.urlopen(api, timeout=30) as resp:
            data = json.loads(resp.read().decode())
        assets = data.get("assets", [])
        url = None
        for asset in assets:
            name = asset.get("name", "")
            if "linux" in name.lower() and ("x86_64" in name or "amd64" in name):
                if name.endswith(".tar.gz") or "echidna" in name.lower():
                    url = asset.get("browser_download_url")
                    break
        if not url:
            print("[WARN] echidna — no linux asset in latest release")
            return False
        dest = Path("/tmp/echidna_dl")
        dest.mkdir(parents=True, exist_ok=True)
        archive = dest / "echidna.tar.gz"
        urllib.request.urlretrieve(url, archive)
        subprocess.run(
            f"tar -xzf {archive} -C {dest}",
            shell=True,
            check=False,
            timeout=120,
        )
        binary = None
        for p in dest.rglob("echidna"):
            if p.is_file() and os.access(p, os.X_OK):
                binary = p
                break
        if not binary:
            for p in dest.rglob("*"):
                if p.is_file() and "echidna" in p.name.lower():
                    binary = p
                    break
        if not binary:
            print("[WARN] echidna — extracted archive but binary not found")
            return False
        target = Path("/usr/local/bin/echidna")
        try:
            subprocess.run(["sudo", "cp", str(binary), str(target)], check=True, timeout=60)
            subprocess.run(["sudo", "chmod", "+x", str(target)], check=True, timeout=30)
        except Exception:
            local = Path.home() / "go" / "bin" / "echidna"
            local.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(binary, local)
            subprocess.run(["chmod", "+x", str(local)], check=False)
        ensure_path()
        return shutil.which("echidna") is not None
    except Exception as exc:
        print(f"[WARN] echidna install failed: {exc}")
        return False


def _panoramix_available() -> bool:
    """panoramix-decompiler is used as: python -m panoramix"""
    try:
        r = subprocess.run(
            [sys.executable, "-m", "panoramix", "--help"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0 or "panoramix" in (r.stdout + r.stderr).lower()
    except Exception:
        return False


def _tool_available(tool: str, category: str) -> bool:
    ensure_path()
    if tool in ("echidna", "gitleaks", "trivy"):
        return shutil.which(tool) is not None
    if category == "pip" and tool == "panoramix-decompiler":
        return _panoramix_available()
    if category == "pip" and tool == "playwright":
        return _playwright_available()
    name = PIP_BINARIES.get(tool, tool) if category == "pip" else tool
    return shutil.which(name) is not None


def _verify_mythril() -> tuple[bool, str]:
    """Run `myth version` after install."""
    ensure_path()
    myth = shutil.which("myth")
    if not myth:
        return False, "myth binary not on PATH"
    try:
        r = subprocess.run(
            [myth, "version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (r.stdout or r.stderr or "").strip()
        if r.returncode == 0 and out:
            return True, out.splitlines()[0][:80]
        return False, out[:120] or f"exit {r.returncode}"
    except Exception as exc:
        return False, str(exc)


def _run_install(cmd: str, category: str) -> bool:
    print(f"[INSTALL] {cmd}")
    try:
        if category == "pip":
            pkg = cmd.split()[-1]
            result = run_pip("install", pkg)
        else:
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=900,
            )
        if result.returncode != 0:
            err = (result.stderr or result.stdout or "unknown error")[:300]
            print(f"[FAILED] {cmd}\n  {err}")
            return False
        return True
    except subprocess.TimeoutExpired:
        print(f"[TIMEOUT] {cmd}")
        return False
    except Exception as exc:
        print(f"[ERROR] {cmd}: {exc}")
        return False


def _print_summary(status: dict[str, list[str]]) -> None:
    """Print ✅ / ⚠️ / ❌ summary — never silent about missing tools."""
    print("\n" + "=" * 50)
    print("DAPA tool status")
    print("=" * 50)

    ok = status.get("ok", [])
    warn = status.get("warn", [])
    fail = status.get("fail", [])

    if ok:
        print(f"✅ {', '.join(ok)}")
    for item in warn:
        print(f"⚠️  {item}")
    for item in fail:
        print(f"❌ {item}")

    if not fail and not warn:
        print("All tools ready.")
    elif fail:
        print("\nAgent will use fallbacks where possible; install failed tools manually.")
    print("=" * 50 + "\n")


def _check_system_tool(name: str, spec: dict) -> bool:
    check_cmd = spec.get("check", [name, "--version"])
    try:
        r = subprocess.run(
            check_cmd,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return shutil.which(name) is not None


def _install_system_tool(name: str, spec: dict) -> bool:
    if sys.platform == "win32":
        print(f"[SKIP] {name} — install manually on Windows (e.g. Git for Windows)")
        return shutil.which(name) is not None
    install_cmd = spec.get("install_linux")
    if not install_cmd:
        return False
    return _run_install(install_cmd, "system")


def check_and_install() -> dict[str, list[str]]:
    ensure_path()

    if clone_skills():
        print(f"[OK] Pashov skills at ~/.dapa/skills")
    else:
        print("[WARN] Pashov skills clone/update skipped or failed (contract audits use fallbacks)")

    try:
        from wordlist_utils import ensure_api_wordlist

        wl = ensure_api_wordlist()
        print(f"[OK] API wordlist at {wl}")
    except Exception as exc:
        print(f"[WARN] API wordlist: {exc}")

    ok: list[str] = []
    warn: list[str] = []
    fail: list[str] = []
    just_installed: list[str] = []

    for name, spec in SYSTEM_TOOLS.items():
        if _check_system_tool(name, spec):
            ok.append(name)
            print(f"[OK] {name}")
            continue
        print(f"[MISSING] {name} — installing...")
        warn.append(f"{name} — installing now")
        if _install_system_tool(name, spec) and _check_system_tool(name, spec):
            ok.append(name)
            just_installed.append(name)
            print(f"[OK] {name} installed")
        else:
            fail.append(f"{name} — install failed (needed for GitHub clone audits)")

    _optional_installers = {
        "echidna": _install_echidna,
        "gitleaks": _install_gitleaks,
        "trivy": _install_trivy,
    }

    for tool in OPTIONAL_TOOLS:
        if _tool_available(tool, "optional"):
            ok.append(tool)
            print(f"[OK] {tool} (optional)")
        else:
            print(f"[MISSING] {tool} (optional) — installing...")
            installer = _optional_installers.get(tool, _install_echidna)
            if installer() and _tool_available(tool, "optional"):
                ok.append(tool)
                print(f"[OK] {tool} installed")
            else:
                warn.append(f"{tool} — optional, install failed (skipped)")

    for category, tools in TOOLS.items():
        for tool, install_cmd in tools.items():
            label = tool
            if _tool_available(tool, category):
                ok.append(label)
                if tool == "mythril":
                    verified, ver = _verify_mythril()
                    if verified:
                        print(f"[OK] mythril — {ver}")
                    else:
                        warn.append(f"mythril on PATH but `myth version` failed: {ver}")
                else:
                    print(f"[OK] {tool}")
                continue

            print(f"[MISSING] {tool} — installing...")
            warn.append(f"{tool} — installing now")

            installed = False
            if tool == "playwright":
                installed = _install_playwright()
            elif tool == "echidna":
                installed = _install_echidna()
            else:
                installed = _run_install(install_cmd, category)

            if installed:
                ensure_path()
                if _tool_available(tool, category):
                    just_installed.append(tool)
                    ok.append(label)
                    print(f"[OK] {tool} installed")

                    if tool == "mythril":
                        verified, ver = _verify_mythril()
                        if verified:
                            print(f"[VERIFY] myth version: {ver}")
                        else:
                            warn.append(f"mythril installed but verify failed: {ver}")
                            fail.append(f"mythril — verify failed: {ver}")
                else:
                    if tool == "panoramix-decompiler":
                        if _panoramix_available():
                            ok.append(label)
                            print(f"[OK] panoramix available via {sys.executable} -m panoramix")
                        else:
                            fail.append(f"panoramix-decompiler — install failed, check pip")
                            print("[FAIL] panoramix-decompiler — not importable as module")
                    else:
                        fail.append(f"{tool} — installed but not on PATH, restart shell")
                        print(f"[WARN] {tool} installed but not on PATH yet")
            else:
                if tool == "panoramix-decompiler":
                    fail.append("panoramix-decompiler — install failed, check pip")
                elif tool == "mythril":
                    fail.append("mythril — install failed, check pip")
                else:
                    fail.append(f"{tool} — install failed")

    # De-duplicate warn/fail vs ok
    warn = [w for w in warn if not any(w.startswith(o) for o in ok)]
    fail = [f for f in fail if f.split(" — ")[0] not in ok]

    result = {
        "ok": ok,
        "warn": warn,
        "fail": fail,
        "installed": ok,
        "just_installed": just_installed,
        "failed": [f.split(" — ")[0] for f in fail],
    }
    _print_summary(result)
    return result


if __name__ == "__main__":
    check_and_install()
