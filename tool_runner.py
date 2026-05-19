"""Async subprocess runner for bug bounty CLI tools."""

from __future__ import annotations

import asyncio
import os
import pathlib
import re
import shlex
import shutil
import sys
from typing import Any

from check_tools import ensure_path
import monitor
from pip_utils import pip_cmd
from rate_limiter import check_rate_limit

ensure_path()


def _ensure_shell_path() -> None:
    """Append common tool locations so subprocess shells find go/cargo binaries."""
    ensure_path()
    extras = [
        os.path.expanduser("~/go/bin"),
        os.path.expanduser("~/.cargo/bin"),
        "/usr/local/bin",
    ]
    path = os.environ.get("PATH", "")
    parts = path.split(os.pathsep) if path else []
    for extra in extras:
        if extra and os.path.isdir(extra) and extra not in parts:
            parts.append(extra)
    os.environ["PATH"] = os.pathsep.join(parts)


_ensure_shell_path()

TIMEOUT = int(os.getenv("TOOL_TIMEOUT_SECONDS", "120"))
OUTPUT_LIMIT = 3000
TOOL_RATE_MAX = int(os.getenv("TOOL_RATE_MAX", "15"))
TOOL_RATE_WINDOW = float(os.getenv("TOOL_RATE_WINDOW", "60"))
STREAM_BATCH_LINES = int(os.getenv("STREAM_BATCH_LINES", "10"))
STREAM_MSG_MAX = int(os.getenv("STREAM_MSG_MAX", "3000"))

# Heavy tools: stream live output to monitor bot
STREAMING_TOOLS = frozenset({
    "subfinder",
    "nuclei",
    "slither",
    "forge_test",
    "semgrep",
})

AVAILABLE_TOOLS = frozenset({
    "subfinder",
    "httpx",
    "nuclei",
    "feroxbuster",
    "rustscan",
    "waybackurls",
    "katana",
    "semgrep",
    "slither",
    "forge_test",
    "mythril",
    "clone_repo",
})

DAPA_REPO_CLONE_DIR = os.getenv("DAPA_REPO_CLONE_DIR", "/tmp/dapa-repo")
SKIP_REPO_DIRS = frozenset({
    "node_modules",
    "test",
    "tests",
    "mock",
    "mocks",
    ".git",
    "lib",
    "out",
    "cache",
    "artifacts",
})
MAX_SOL_FILES = int(os.getenv("CLONE_REPO_MAX_FILES", "80"))
MAX_SOL_CHARS_PER_FILE = int(os.getenv("CLONE_REPO_MAX_CHARS", "12000"))


def _shell_quote(value: str) -> str:
    return shlex.quote(str(value))


ETH_RPC_URL = os.getenv("ETH_RPC_URL", "https://eth-mainnet.public.blastapi.io")
BSC_RPC_URL = os.getenv("BSC_RPC_URL", "https://bsc-dataseed.binance.org")

SEMGRP_SOLIDITY_FLAGS = "--config p/defi --config p/smart-contracts"
DEFAULT_SOLC_VERSION = "0.8.24"


def semgrep_command(path: str) -> str:
    return f"semgrep {SEMGRP_SOLIDITY_FLAGS} {_shell_quote(path)} --quiet"


def is_tool_output_unusable(
    output: str | None,
    result: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """
    True when output must not be treated as real tool data.
    Covers empty/None, [SKIP], [NOT FOUND], and failed runs.
    """
    if result is not None and not result.get("ran", False):
        err = result.get("error") or "tool did not run"
        return True, err

    text = (output or "").strip()
    if not text:
        return True, "empty output"

    upper = text.upper()
    for marker in ("[SKIP]", "[NOT FOUND]", "NOT FOUND", "[EMPTY]", "TOOL UNAVAILABLE"):
        if marker in upper:
            return True, f"marker {marker.strip('[]')} in output"

    if text.startswith("[ERROR]") or text.startswith("[SKIP]"):
        return True, text[:200]

    return False, ""


def _should_skip_repo_dir(part: str) -> bool:
    return part.lower() in SKIP_REPO_DIRS


def read_repo_sol_sources(repo_path: str) -> tuple[str, list[str]]:
    """Walk repo and return combined corpus + file paths for .sol files."""
    root = pathlib.Path(repo_path)
    if not root.is_dir():
        return "", []

    sections: list[str] = []
    paths: list[str] = []
    count = 0

    for path in sorted(root.rglob("*.sol")):
        if count >= MAX_SOL_FILES:
            break
        rel_parts = path.relative_to(root).parts
        if any(_should_skip_repo_dir(p) for p in rel_parts):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        paths.append(rel)
        sections.append(f"=== FILE: {rel} ===\n{content[:MAX_SOL_CHARS_PER_FILE]}")
        count += 1

    return "\n\n".join(sections), paths


async def run_clone_repo(
    url: str,
    user_id: int | None = None,
    dest: str | None = None,
) -> dict[str, Any]:
    """
    git clone --depth 1 <url> then read all .sol files (skip node_modules/test/mock).
    Returns structured result; stores corpus on session when user_id set.
    """
    repo_url = (url or "").strip()
    target_dir = dest or DAPA_REPO_CLONE_DIR

    if not repo_url:
        return _tool_result(error="clone_repo requires url", exit_code=1, ran=False)

    clone_url = repo_url if repo_url.endswith(".git") else f"{repo_url}.git"
    if os.path.exists(target_dir):
        shutil.rmtree(target_dir, ignore_errors=True)

    cmd = f"git clone --depth 1 {_shell_quote(clone_url)} {_shell_quote(target_dir)}"
    shell = await run_shell(cmd, timeout=int(os.getenv("GIT_CLONE_TIMEOUT", "300")))

    if shell.get("exit_code") != 0:
        err = (shell.get("error") or shell.get("output") or "git clone failed")[:500]
        return _tool_result(
            output=None,
            error=err,
            exit_code=shell.get("exit_code", 1),
            command=cmd,
            ran=False,
        )

    corpus, paths = read_repo_sol_sources(target_dir)
    if not corpus:
        return _tool_result(
            output=f"[NOT FOUND] No .sol files under {target_dir}",
            error="no solidity sources",
            exit_code=1,
            command=cmd,
            ran=False,
        )

    if user_id is not None:
        try:
            from session import update_user_session

            update_user_session(
                user_id,
                repo_source_corpus=corpus,
                repo_clone_path=target_dir,
                local_path=target_dir,
            )
        except Exception:
            pass

    summary = (
        f"Cloned {clone_url} → {target_dir}\n"
        f"Read {len(paths)} .sol file(s):\n"
        + "\n".join(f"  - {p}" for p in paths[:40])
    )
    if len(paths) > 40:
        summary += f"\n  ... and {len(paths) - 40} more"

    output = f"{summary}\n\n{corpus[:OUTPUT_LIMIT]}"
    return _tool_result(
        output=output,
        error="",
        exit_code=0,
        command=cmd,
        ran=True,
    )


def fix_foundry_toml(repo_path: str) -> bool:
    """Patch bare solc version constraints: '0.8.24' -> '=0.8.24'."""
    toml = pathlib.Path(repo_path) / "foundry.toml"
    if not toml.is_file():
        return False
    content = toml.read_text(encoding="utf-8", errors="replace")
    fixed = re.sub(
        r"version\s*=\s*['\"](?!=)(\d+\.\d+\.\d+)['\"]",
        r"version = '=\1'",
        content,
    )
    if fixed != content:
        toml.write_text(fixed, encoding="utf-8")
        return True
    return False


def solc_version_from_foundry(repo_path: str) -> str | None:
    toml = pathlib.Path(repo_path) / "foundry.toml"
    if not toml.is_file():
        return None
    text = toml.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"version\s*=\s*['\"]=?(\d+\.\d+\.\d+)['\"]", text)
    return m.group(1) if m else None


async def ensure_solc_version(version: str) -> str:
    """Install and activate solc via solc-select (best-effort)."""
    lines = [f"[solc-select] target version {version}"]
    if not shutil.which("solc-select"):
        pip_install = " ".join(pip_cmd("install", "solc-select", "-q"))
        pip = await run_shell(pip_install, timeout=180)
        lines.append(_format_result(pip, "pip"))
        ensure_path()

    if not shutil.which("solc-select"):
        lines.append("[WARN] solc-select not available — skipping solc pin")
        return "\n".join(lines)

    for cmd in (f"solc-select install {version}", f"solc-select use {version}"):
        result = await run_shell(cmd, timeout=180)
        lines.append(f"$ {cmd}\n{_format_result(result)}")

    return "\n".join(lines)


async def prepare_foundry_repo(repo_path: str) -> str:
    """Fix foundry.toml and pin solc before forge build."""
    parts: list[str] = []
    if fix_foundry_toml(repo_path):
        parts.append("[OK] Patched foundry.toml (version constraint -> =X.Y.Z)")
    version = solc_version_from_foundry(repo_path) or DEFAULT_SOLC_VERSION
    parts.append(await ensure_solc_version(version))
    return "\n".join(parts)


async def run_forge_build_resilient(
    repo_path: str,
    timeout: int = 180,
    *,
    stream: bool = False,
) -> tuple[bool, str]:
    """Try forge build; auto-fix foundry.toml and retry once on failure."""
    await prepare_foundry_repo(repo_path)
    cmd = f"cd {_shell_quote(repo_path)} && forge build"
    result = await run_shell(cmd, timeout=timeout, stream=stream, stream_label="forge build")
    report = f"$ forge build\n{_format_result(result, 'forge')}"

    if result.get("exit_code") == 0:
        return True, report

    fix_foundry_toml(repo_path)
    retry = await run_shell(cmd, timeout=timeout, stream=stream, stream_label="forge build (retry)")
    report += f"\n\n[RETRY] after foundry.toml patch\n{_format_result(retry, 'forge')}"
    ok = retry.get("exit_code") == 0
    return ok, report


async def run_slither_resilient(
    repo_path: str,
    slither_target: str,
    *,
    compile_failed: bool = False,
    timeout: int = 180,
    stream: bool = False,
) -> str:
    """Run slither; use --no-compile when forge build failed."""
    target = _shell_quote(slither_target)
    if compile_failed:
        cmd = f"slither {target} --no-compile"
        result = await run_shell(cmd, timeout=timeout, stream=stream, stream_label="slither")
        return f"$ {cmd}\n{_format_result(result, 'slither')}"

    cmd = f"slither {target}"
    result = await run_shell(cmd, timeout=timeout, stream=stream, stream_label="slither")
    if result.get("exit_code") == 0 or result.get("output"):
        return f"$ {cmd}\n{_format_result(result, 'slither')}"

    fallback = f"slither {target} --no-compile"
    fb = await run_shell(fallback, timeout=timeout, stream=stream, stream_label="slither (no-compile)")
    return (
        f"$ {cmd}\n{_format_result(result, 'slither')}\n\n"
        f"[FALLBACK] $ {fallback}\n{_format_result(fb, 'slither')}"
    )


async def run_forge_pipeline(
    repo_path: str,
    user_id: int | None = None,
    *,
    stream: bool = False,
) -> str:
    """
    Resilient Foundry pipeline: prep solc → build (retry) → test → summary.
    Never aborts the hunt on config/compile errors.
    """
    if not shutil.which("forge"):
        return (
            "[SKIP] `forge` not on PATH. Install Foundry: "
            "curl -L https://foundry.paradigm.xyz | bash && foundryup"
        )

    sections: list[str] = ["=== Forge pipeline ==="]
    sections.append(await prepare_foundry_repo(repo_path))

    build_ok, build_report = await run_forge_build_resilient(repo_path, stream=stream)
    sections.append(build_report)

    if build_ok:
        test = await run_shell(
            f"cd {_shell_quote(repo_path)} && forge test -vvv",
            timeout=300,
            stream=stream,
            stream_label="forge test",
        )
        sections.append(f"$ forge test -vvv\n{_format_result(test, 'forge')}")
    else:
        sections.append(
            "[WARN] forge build failed — skipping forge test. "
            "Use slither with --no-compile and semgrep for findings."
        )

    sections.append(
        f"\n=== Forge summary ===\nbuild: {'OK' if build_ok else 'FAILED (hunt continues)'}"
    )
    return "\n".join(sections)


async def run_solidity_audit_pipeline(
    repo_path: str,
    scan_path: str | None = None,
    *,
    stream: bool = False,
) -> str:
    """
    Full Solidity repo audit: forge (resilient) → slither → semgrep.
    Used by repo_audit for Foundry/Hardhat projects.
    """
    from path_utils import slither_path

    scan = scan_path or slither_path(repo_path)
    slither_target = slither_path(repo_path)

    sections: list[str] = []
    build_ok, build_report = await run_forge_build_resilient(repo_path, stream=stream)
    sections.append(build_report)

    if build_ok:
        test = await run_shell(
            f"cd {_shell_quote(repo_path)} && forge test -vvv",
            timeout=300,
            stream=stream,
            stream_label="forge test",
        )
        sections.append(f"$ forge test -vvv\n{_format_result(test, 'forge')}")

    sections.append(
        await run_slither_resilient(
            repo_path, slither_target, compile_failed=not build_ok, stream=stream,
        )
    )

    semgrep_cmd = semgrep_command(scan)
    semgrep_result = await run_shell(
        semgrep_cmd, timeout=180, stream=stream, stream_label="semgrep",
    )
    sections.append(f"$ {semgrep_cmd}\n{_format_result(semgrep_result, 'semgrep')}")

    sections.append(
        f"\n=== Pipeline summary ===\n"
        f"forge build: {'OK' if build_ok else 'FAILED (continued)'}\n"
        f"slither: {'--no-compile' if not build_ok else 'normal'}\n"
        f"semgrep: {SEMGRP_SOLIDITY_FLAGS}"
    )
    return "\n".join(sections)


def _build_command(tool: str, args: dict[str, Any]) -> str | None:
    target = args.get("target") or args.get("domain") or args.get("url") or ""
    path = args.get("path") or args.get("directory") or args.get("local_path") or "/tmp/bounty-target/"
    targets = args.get("targets") or args.get("hosts") or target
    url = target if str(target).startswith("http") else f"https://{target}"

    builders: dict[str, str] = {
        "subfinder": f"subfinder -d {_shell_quote(target)} -silent",
        "httpx": (
            f"echo {_shell_quote(targets)} | httpx -silent -status-code -title "
            f"-tech-detect -follow-redirects"
        ),
        "nuclei": (
            f"nuclei -u {_shell_quote(url)} -severity critical,high,medium -silent "
            f"-timeout 10 -rate-limit 50"
        ),
        "feroxbuster": (
            f"feroxbuster -u {_shell_quote(url)} -q --time-limit {min(TIMEOUT, 180)}s"
        ),
        "rustscan": f"rustscan -a {_shell_quote(target)} -- -sV -T4",
        "waybackurls": f"echo {_shell_quote(target)} | waybackurls",
        "katana": f"katana -u {_shell_quote(url)} -depth 3 -silent -jc",
        "semgrep": semgrep_command(path),
        "slither": f"slither {_shell_quote(path)}",
        "forge_test": f"cd {_shell_quote(path)} && forge test -vvv",
        "mythril": (
            f"myth analyze --address {_shell_quote(target)} "
            f"--rpc {_shell_quote(args.get('rpc') or ETH_RPC_URL)} "
            f"--max-depth 8 --execution-timeout 90"
        ),
    }

    if tool not in builders:
        return None
    if tool in ("subfinder", "httpx", "nuclei", "feroxbuster", "rustscan", "waybackurls", "katana"):
        if not target and not targets:
            return None
    if tool in ("semgrep", "slither", "forge_test") and not path:
        return None
    if tool == "mythril" and not target:
        return None
    return builders[tool]


def _format_result(result: dict[str, Any], tool: str = "") -> str:
    """Turn run_shell dict into a single string for the agent."""
    output = (result.get("output") or "").strip()
    error = (result.get("error") or "").strip()
    code = result.get("exit_code", 0)

    if output:
        text = output
    elif error:
        text = f"[ERROR] {tool} exit {code}: {error}" if tool else error
    elif code == -1 and "Timed out" in output:
        text = output
    else:
        text = f"[EMPTY] {tool} returned no output" if tool else "[EMPTY] no output"

    if len(text) > OUTPUT_LIMIT:
        text = text[:OUTPUT_LIMIT] + f"\n\n...[truncated {len(text) - OUTPUT_LIMIT} chars]"
    return text


def _sanitize_stream_chunk(text: str) -> str:
    """Avoid breaking Telegram markdown code fences."""
    return text.replace("```", "'''")[:STREAM_MSG_MAX]


async def _send_stream_chunk(
    bot,
    chat_id: int,
    label: str,
    buffer: str,
    *,
    suffix: str = "",
) -> None:
    if not buffer.strip():
        return
    body = _sanitize_stream_chunk(buffer)
    header = f"📟 *{label}*{suffix}\n"
    try:
        from telegram.constants import ParseMode

        await bot.send_message(
            chat_id=chat_id,
            text=f"{header}```\n{body}\n```",
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except Exception:
        try:
            await bot.send_message(
                chat_id=chat_id,
                text=f"{header}{body[:4096]}",
                disable_web_page_preview=True,
            )
        except Exception:
            pass


async def run_tool_streaming(
    command: str,
    bot,
    chat_id: int,
    *,
    label: str = "tool",
    timeout: int | None = None,
) -> dict[str, Any]:
    """
    Run a shell command and stream stdout/stderr to Telegram in batches.
    Returns {output, error, exit_code} with full captured output for the agent.
    """
    ensure_path()
    limit = timeout or TIMEOUT
    buffer = ""
    full_output: list[str] = []
    lines_since_flush = 0

    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=os.environ.copy(),
        )
    except Exception as exc:
        return {"output": f"Failed: {exc}", "error": "", "exit_code": -1}

    async def _read_stream(stream: asyncio.StreamReader | None) -> None:
        nonlocal buffer, lines_since_flush
        if stream is None:
            return
        while True:
            line = await stream.readline()
            if not line:
                break
            decoded = line.decode("utf-8", errors="replace").rstrip("\n\r")
            if not decoded:
                continue
            full_output.append(decoded)
            buffer += decoded + "\n"
            lines_since_flush += 1
            if lines_since_flush >= STREAM_BATCH_LINES:
                await _send_stream_chunk(bot, chat_id, label, buffer)
                buffer = ""
                lines_since_flush = 0

    async def _run_streams() -> None:
        await asyncio.gather(
            _read_stream(proc.stdout),
            _read_stream(proc.stderr),
        )
        await proc.wait()

    try:
        await asyncio.wait_for(_run_streams(), timeout=limit)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        if buffer.strip():
            await _send_stream_chunk(bot, chat_id, label, buffer, suffix=" _(timeout)_")
        return {
            "output": "\n".join(full_output)[:OUTPUT_LIMIT] or f"Timed out after {limit}s",
            "error": "",
            "exit_code": -1,
        }

    if buffer.strip():
        await _send_stream_chunk(bot, chat_id, label, buffer, suffix=" _(done)_")

    combined = "\n".join(full_output)
    exit_code = proc.returncode if proc.returncode is not None else 0
    return {
        "output": combined[:OUTPUT_LIMIT],
        "error": "",
        "exit_code": exit_code,
    }


async def run_shell(
    command: str,
    timeout: int | None = None,
    *,
    stream: bool = False,
    stream_label: str = "tool",
) -> dict[str, Any]:
    """
    Execute a shell command as async subprocess.
    Returns {output, error, exit_code}.
    When stream=True and monitor bot is configured, output is streamed live.
    """
    if stream:
        bot, chat_id = monitor.get_stream_target()
        if bot is not None and chat_id is not None:
            return await run_tool_streaming(
                command,
                bot,
                chat_id,
                label=stream_label,
                timeout=timeout,
            )

    ensure_path()
    limit = timeout or TIMEOUT

    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=os.environ.copy(),
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=limit)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {
                "output": f"Timed out after {limit}s",
                "error": "",
                "exit_code": -1,
            }

        out = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace").strip()
        return {
            "output": out[:OUTPUT_LIMIT],
            "error": err[:500],
            "exit_code": proc.returncode or 0,
        }
    except Exception as exc:
        return {
            "output": f"Failed: {exc}",
            "error": "",
            "exit_code": -1,
        }


_FAILURE_MARKERS = (
    "[ERROR]",
    "[SKIP]",
    "[NOT FOUND]",
    "[RATE LIMIT]",
    "[EMPTY]",
    "TOOL UNAVAILABLE",
    "Failed:",
)


def _tool_result(
    *,
    output: str | None = None,
    error: str = "",
    exit_code: int = 0,
    command: str = "",
    ran: bool | None = None,
) -> dict[str, Any]:
    out = (output or "").strip()
    err = (error or "").strip()
    if ran is None:
        ran = _assess_tool_ran(out, err, exit_code)
    return {
        "output": out if out else None,
        "error": err,
        "exit_code": exit_code,
        "command": command,
        "ran": ran,
    }


def _assess_tool_ran(output: str, error: str, exit_code: int) -> bool:
    """True only when there is real stdout and no failure markers."""
    combined = f"{output}\n{error}".lower()
    if any(marker.lower() in output for marker in _FAILURE_MARKERS):
        return False
    if "not on path" in combined or "not installed" in combined:
        return False
    if "not found" in combined and any(
        x in combined for x in ("command", "binary", "which", "no such file")
    ):
        return False
    if not output.strip():
        return False
    if exit_code != 0 and not output.strip():
        return False
    return True


def _text_to_tool_result(text: str, command: str = "", exit_code: int | None = None) -> dict[str, Any]:
    code = exit_code if exit_code is not None else (1 if any(m in text for m in _FAILURE_MARKERS) else 0)
    return _tool_result(output=text, command=command, exit_code=code)


async def run_tool_raw(tool: str, args: dict[str, Any], user_id: int | None = None) -> dict[str, Any]:
    """Execute a tool and return structured {output, error, exit_code, command, ran}."""
    tool = tool.lower().strip()
    if tool not in AVAILABLE_TOOLS:
        return _tool_result(
            output=f"[ERROR] Unknown tool '{tool}'. Available: {', '.join(sorted(AVAILABLE_TOOLS))}",
            exit_code=1,
            ran=False,
        )

    rate_key = f"tool:{user_id or 'global'}"
    allowed, wait = check_rate_limit(rate_key, TOOL_RATE_MAX, TOOL_RATE_WINDOW)
    if not allowed:
        return _tool_result(
            output=f"[RATE LIMIT] Tool execution limit reached. Wait {wait:.0f}s and retry.",
            exit_code=1,
            ran=False,
        )

    path = args.get("path") or args.get("directory") or args.get("local_path") or ""
    use_stream = tool in STREAMING_TOOLS and monitor.is_enabled()

    if tool == "forge_test":
        if not path:
            return _tool_result(output="[ERROR] forge_test requires args.path", exit_code=1, ran=False)
        cmd = f"cd {path} && forge build && forge test -vvv"
        text = await run_forge_pipeline(path, user_id=user_id, stream=use_stream)
        return _text_to_tool_result(text, command=cmd)

    if tool == "slither":
        if not path:
            return _tool_result(output="[ERROR] slither requires args.path", exit_code=1, ran=False)
        repo = os.path.dirname(path) if os.path.isfile(path) else path
        cmd = f"slither {path}"
        text = await run_slither_resilient(
            repo,
            path,
            compile_failed=bool(args.get("no_compile")),
            stream=use_stream,
        )
        return _text_to_tool_result(text, command=cmd)

    if tool == "semgrep":
        if not path:
            return _tool_result(output="[ERROR] semgrep requires args.path", exit_code=1, ran=False)
        cmd = semgrep_command(path)
        shell = await run_shell(cmd, timeout=TIMEOUT, stream=use_stream, stream_label="semgrep")
        return _tool_result(
            output=_format_result(shell, tool),
            error=shell.get("error") or "",
            exit_code=shell.get("exit_code", 0),
            command=cmd,
        )

    if tool == "clone_repo":
        url = args.get("url") or args.get("target") or args.get("repo") or ""
        dest = args.get("path") or args.get("dest") or DAPA_REPO_CLONE_DIR
        return await run_clone_repo(url, user_id=user_id, dest=dest)

    command = _build_command(tool, args)
    if not command:
        return _tool_result(
            output=f"[ERROR] {tool} requires args: target/domain/url (or path for semgrep/slither)",
            exit_code=1,
            ran=False,
        )

    binary = command.split()[0]
    if tool == "mythril":
        binary = shutil.which("myth") or "myth"
    if not shutil.which(binary):
        msg = (
            f"[SKIP] `{binary}` not on PATH. "
            f"Restart the bot after check_tools installs it, or install manually."
        )
        return _tool_result(output=msg, exit_code=1, command=command, ran=False)

    shell = await run_shell(command, stream=use_stream, stream_label=tool)
    if shell["exit_code"] != 0 and not shell.get("output"):
        shell["output"] = f"[ERROR] {tool} exit {shell['exit_code']}: {shell.get('error', '')}"
    return _tool_result(
        output=_format_result(shell, tool),
        error=shell.get("error") or "",
        exit_code=shell.get("exit_code", 0),
        command=command,
    )


async def verified_run_tool(
    tool: str,
    args: dict[str, Any],
    user_id: int | None = None,
) -> dict[str, Any]:
    """
    Run a tool and verify it actually executed with real output.
    Never returns ran=True for empty, missing-binary, or error-marked output.
    """
    raw = await run_tool_raw(tool, args, user_id=user_id)
    command = raw.get("command") or tool
    output = raw.get("output") or ""
    error = raw.get("error") or ""
    combined = f"{output}\n{error}".lower()

    if "not found" in combined and any(
        x in combined for x in ("command", "binary", "path", "which", "install", "no such file")
    ):
        return _tool_result(
            output=None,
            error=f"{tool} is not installed or not on PATH",
            exit_code=1,
            command=command,
            ran=False,
        )

    if any(marker in output for marker in _FAILURE_MARKERS):
        return _tool_result(
            output=None,
            error=output or error or f"{tool} failed",
            exit_code=raw.get("exit_code", 1),
            command=command,
            ran=False,
        )

    unusable, reason = is_tool_output_unusable(output, raw)
    if unusable:
        return _tool_result(
            output=None,
            error=reason or f"{tool} returned unusable output",
            exit_code=raw.get("exit_code", 1),
            command=command,
            ran=False,
        )

    return {
        **raw,
        "output": output,
        "command": command,
        "ran": True,
    }


async def run_tool(tool: str, args: dict[str, Any], user_id: int | None = None) -> str:
    """Run tool; return stdout string (legacy). Errors as [ERROR] lines."""
    verified = await verified_run_tool(tool, args, user_id=user_id)
    if not verified.get("ran"):
        return f"[ERROR] {verified.get('error') or 'tool did not run'}"
    return verified.get("output") or ""


_BLOCKED_CMD = re.compile(
    r"\b(rm\s+-rf\s+[/~]|mkfs\.|dd\s+if=/dev/zero|>\s*/dev/sd|:(){ :|:& };:)",
    re.IGNORECASE,
)


def _is_blocked_command(command: str) -> bool:
    return bool(_BLOCKED_CMD.search(command))


_SHELL_BUILTINS = frozenset({
    "cd", "echo", "printf", "true", "false", "test", "[", "export", "set",
    "source", ".", "exit", "return", "local", "readonly", "unset", "which",
    "command", "type", "pwd", "dirs", "pushd", "popd",
})


def _first_command_token(command: str) -> str | None:
    """First executable token (before &&, ||, ;)."""
    segment = re.split(r"\s*(?:&&|\|\||;)\s*", command.strip(), maxsplit=1)[0]
    if not segment:
        return None
    try:
        parts = shlex.split(segment)
    except ValueError:
        parts = segment.split()
    return parts[0] if parts else None


async def _binary_exists_on_path(command: str) -> str | None:
    """
    Verify the primary binary exists before running.
    Returns error message if missing, else None.
    """
    token = _first_command_token(command)
    if not token:
        return "empty command"
    if token.startswith(("./", "../")) or (token.startswith("/") and len(token) > 1):
        return None
    if token in _SHELL_BUILTINS:
        return None

    check = f"command -v {shlex.quote(token)}"
    try:
        proc = await asyncio.create_subprocess_shell(
            check,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=os.environ.copy(),
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
        if not out.decode("utf-8", errors="replace").strip():
            return f"{token} not installed. Run: check_tools.py"
    except Exception as exc:
        return f"could not verify {token}: {exc}"
    return None


def _failed_run(
    command: str,
    error: str,
    *,
    exit_code: int = 1,
) -> dict[str, Any]:
    return {
        "output": "",
        "error": error,
        "exit_code": exit_code,
        "command": command,
        "ran": False,
    }


def _success_run(
    command: str,
    output: str,
    error: str,
    exit_code: int,
) -> dict[str, Any]:
    text = (output or "").strip()
    if not text:
        return _failed_run(
            command,
            error or "command produced no stdout",
            exit_code=exit_code or 1,
        )
    result = {
        "output": text[:OUTPUT_LIMIT],
        "error": (error or "")[:500],
        "exit_code": exit_code,
        "command": command,
        "ran": True,
    }
    unusable, reason = is_tool_output_unusable(text, result)
    if unusable:
        return _failed_run(command, reason or "unusable output", exit_code=exit_code or 1)
    return result


async def verified_run(
    command: str,
    user_id: int | None = None,
    *,
    stream: bool | None = None,
    timeout: int | None = None,
) -> dict[str, Any]:
    """
    Execute an exact bash command on the host shell via asyncio subprocess.
    Returns {output, error, exit_code, command, ran}.
    """
    cmd = (command or "").strip()
    limit = timeout or TIMEOUT

    if not cmd:
        return _failed_run("", "empty command")

    if _is_blocked_command(cmd):
        return _failed_run(cmd, "command blocked for safety")

    rate_key = f"tool:{user_id or 'global'}"
    allowed, wait = check_rate_limit(rate_key, TOOL_RATE_MAX, TOOL_RATE_WINDOW)
    if not allowed:
        return _failed_run(cmd, f"rate limit — wait {wait:.0f}s")

    _ensure_shell_path()

    missing = await _binary_exists_on_path(cmd)
    if missing:
        return _failed_run(cmd, missing)

    # Optional live stream to monitor bot (heavy commands)
    use_stream = stream if stream is not None else monitor.is_enabled()
    if use_stream:
        bot, chat_id = monitor.get_stream_target()
        if bot is not None and chat_id is not None:
            streamed = await run_tool_streaming(cmd, bot, chat_id, label=cmd[:60], timeout=limit)
            output = (streamed.get("output") or "").strip()
            error = (streamed.get("error") or "").strip()
            exit_code = int(streamed.get("exit_code") or 0)
            if "not found" in error.lower():
                return _failed_run(cmd, error, exit_code=exit_code or 127)
            return _success_run(cmd, output, error, exit_code)

    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=os.environ.copy(),
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=limit)
        output = stdout.decode("utf-8", errors="replace").strip()
        error = stderr.decode("utf-8", errors="replace").strip()
        exit_code = proc.returncode if proc.returncode is not None else 0

        if "not found" in error.lower() and not output:
            return _failed_run(cmd, error, exit_code=exit_code or 127)

        return _success_run(cmd, output, error, exit_code)
    except asyncio.TimeoutError:
        return _failed_run(cmd, f"Timed out after {limit}s", exit_code=-1)
    except Exception as exc:
        return _failed_run(cmd, str(exc), exit_code=-1)
