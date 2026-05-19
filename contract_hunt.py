"""
Contract source acquisition + local folder audit + bytecode analysis pipeline.
Etherscan → RPC bytecode → Mythril → Panoramix → 4byte → AI (never stop at step 1).
"""

from __future__ import annotations

import logging
import os
import re
import sys
from typing import Any

import httpx

from path_utils import slither_path
from tool_runner import run_shell, run_tool

log = logging.getLogger("dapa.contract")

ETH_RPC_URL = os.getenv("ETH_RPC_URL", "https://eth-mainnet.public.blastapi.io")
BSC_RPC_URL = os.getenv("BSC_RPC_URL", "https://bsc-dataseed.binance.org")
ETHERSCAN_KEY = os.getenv("ETHERSCAN_API_KEY", "")
OUT_DIR = "/tmp/bounty-target"
BYTECODE_TMP = "/tmp/target.bin"

PUSH4_SELECTOR_RE = re.compile(r"63([0-9a-fA-F]{8})")

# EVM opcode bytes (post-push data) — heuristic bytecode review
DANGEROUS_OPCODE_HINTS = {
    "f4": "DELEGATECALL — proxy/upgrade risk",
    "f1": "CALL — external call / reentrancy surface",
    "ff": "SELFDESTRUCT",
    "55": "SSTORE — state write",
    "54": "SLOAD",
    "31": "BALANCE",
    "3b": "EXTCODESIZE",
    "3c": "EXTCODECOPY",
    "32": "ORIGIN — tx.origin usage",
    "40": "BLOCKHASH",
}
MYTHRIL_FAIL_MARKERS = (
    "traceback",
    "importerror",
    "modulenotfounderror",
    "no module named",
    "cannot import",
    "install failed",
    "not installed",
)


async def contract_source_pipeline(
    address: str,
    *,
    chain: str = "eth",
    user_id: int = 0,
) -> str:
    rpc = BSC_RPC_URL if chain.lower() == "bsc" else ETH_RPC_URL
    logs: list[str] = []

    logs.append("=== Step 1: Etherscan source ===")
    eth_out = await _fetch_etherscan(address)
    logs.append(eth_out)
    if eth_out.startswith("ok:") or "saved:" in eth_out:
        return "\n".join(logs)

    logs.append("\n=== Step 2: RPC eth_getCode ===")
    bytecode = await _fetch_bytecode(address, rpc)
    if not bytecode or bytecode in ("0x", "0x0"):
        logs.append("[RPC] No bytecode at address (EOA or wrong chain?)")
        logs.append(
            "\n=== Pipeline end ===\n"
            "Etherscan failed and no bytecode on-chain. "
            "Try a local repo path or verify address/chain."
        )
        return "\n".join(logs)

    logs.append(f"[RPC] Bytecode retrieved ({len(bytecode)} chars)")
    bc_analysis = await bytecode_analysis_pipeline(
        address,
        bytecode,
        rpc,
        user_id=user_id,
    )
    logs.append(bc_analysis)
    return "\n".join(logs)


async def bytecode_analysis_pipeline(
    address: str,
    bytecode: str,
    rpc_url: str,
    *,
    user_id: int = 0,
) -> str:
    """
    Analyze contract when only bytecode is available (no verified source).
    Never gives up after a single tool failure — runs full fallback chain.
    """
    sections: list[str] = ["\n=== Bytecode analysis pipeline ==="]
    bytecode_hex = bytecode if bytecode.startswith("0x") else f"0x{bytecode}"

    # Step 1 — save bytecode to temp file
    sections.append("\n--- Step 1: Save bytecode ---")
    save_msg = _save_bytecode_file(bytecode_hex)
    sections.append(save_msg)

    os.makedirs(OUT_DIR, exist_ok=True)
    bc_path = os.path.join(OUT_DIR, f"{address}.bytecode")
    with open(bc_path, "w", encoding="utf-8") as f:
        f.write(bytecode_hex)

    # Step 2 — Mythril (optional; often broken on Python 3.12)
    sections.append("\n--- Step 2: Mythril ---")
    myth_ok, myth_preflight = await _mythril_preflight()
    if not myth_ok:
        sections.append(
            f"[SKIP] Mythril unavailable — {myth_preflight[:400]}\n"
            "Falling back to Panoramix, manual bytecode inspection, and Slither "
            "(if source exists under /tmp/bounty-target)."
        )
        myth_out = ""
    else:
        myth_out = await _run_mythril(address, rpc_url)
        sections.append(myth_out)

    decompiled = ""
    myth_findings = _mythril_succeeded(myth_out) if myth_out else False

    # Step 3 — Panoramix when Mythril missing or failed
    if not myth_findings:
        sections.append("\n--- Step 3: Panoramix decompile ---")
        pan_out, decompiled = await _run_panoramix(bytecode_hex)
        sections.append(pan_out)
    else:
        sections.append("\n[OK] Mythril reported issues — Panoramix skipped")

    # Step 4 — Manual bytecode / cast disassembly
    sections.append("\n--- Step 4: Manual bytecode inspection ---")
    sections.append(_manual_bytecode_inspection(bytecode_hex))

    cast_out = await _run_cast_disassemble()
    if cast_out:
        sections.append(cast_out)

    # Step 5 — Slither on fetched source if Etherscan left files in OUT_DIR
    slither_out = await _run_slither_if_source(address, user_id=user_id)
    if slither_out:
        sections.append("\n--- Step 5: Slither (local source) ---")
        sections.append(slither_out)

    # Step 6 — 4byte.directory selectors
    sections.append("\n--- Step 6: 4byte.directory selectors ---")
    fourbyte_out = await _resolve_4byte_selectors(bytecode_hex)
    sections.append(fourbyte_out)

    # Step 7 — AI review (best available context)
    sections.append("\n--- Step 7: AI bytecode review ---")
    analysis_input = _best_analysis_input(decompiled, myth_out, sections)
    if _has_analyzable_content(analysis_input):
        ai_out = await _ai_analyze_bytecode(
            address,
            analysis_input,
            fourbyte_out,
            user_id=user_id,
        )
        sections.append(ai_out)
    else:
        sections.append(
            "[WARN] Limited bytecode context for AI. "
            f"Review saved bytecode: {bc_path} and {BYTECODE_TMP}. "
            "Fix Mythril: pip install 'mythril<0.24' or use Python 3.10 venv. "
            "Panoramix: pip install panoramix-decompiler"
        )

    if not _pipeline_found_anything("\n".join(sections)):
        sections.append(
            "\n=== Pipeline summary ===\n"
            "Bytecode retrieved and inspected (4byte + opcode heuristics). "
            "Mythril may be broken on this Python — use a local verified repo "
            "with `/hunt <addr> /path/to/repo` for full Slither/Semgrep coverage."
        )

    return "\n".join(sections)


async def local_folder_audit(local_path: str, user_id: int | None = None) -> str:
    if not os.path.isdir(local_path):
        return f"[ERROR] Local path does not exist: {local_path}"

    slither_target = slither_path(local_path)
    sections = [
        f"=== Local audit: {local_path} ===",
        f"Slither target: {slither_target}",
    ]

    sections.append(f"\n--- Forge (build + test) ---\n{await run_tool('forge_test', {'path': local_path}, user_id=user_id)}")
    sections.append(f"\n--- Slither ---\n{await run_tool('slither', {'path': slither_target}, user_id=user_id)}")
    sections.append(f"\n--- Semgrep ---\n{await run_tool('semgrep', {'path': slither_target}, user_id=user_id)}")
    return "\n".join(sections)


def _save_bytecode_file(bytecode_hex: str) -> str:
    try:
        raw = bytecode_hex[2:] if bytecode_hex.startswith("0x") else bytecode_hex
        data = bytes.fromhex(raw)
        with open(BYTECODE_TMP, "wb") as f:
            f.write(data)
        return f"[OK] Bytecode saved to {BYTECODE_TMP} ({len(data)} bytes)"
    except ValueError as exc:
        with open(BYTECODE_TMP, "w", encoding="utf-8") as f:
            f.write(bytecode_hex)
        return f"[WARN] Saved as text to {BYTECODE_TMP} (hex decode failed: {exc})"


async def _mythril_preflight() -> tuple[bool, str]:
    """Verify myth CLI actually runs (catches broken pip installs on Py3.12)."""
    myth = _myth_binary()
    if not myth:
        return False, "myth binary not on PATH"

    result = await run_shell(f"{_q(myth)} version", timeout=20)
    combined = ((result.get("output") or "") + (result.get("error") or "")).strip()
    if _is_tool_crash_output(combined) or result.get("exit_code", 1) not in (0, None):
        return False, combined[:500] or f"exit {result.get('exit_code')}"
    return True, combined[:120]


async def _run_mythril(address: str, rpc_url: str) -> str:
    myth = _myth_binary()
    if not myth:
        return (
            "[SKIP] mythril not installed — run bot startup or: "
            f"{sys.executable} -m pip install mythril"
        )

    cmd = (
        f"{_q(myth)} analyze --address {_q(address)} "
        f"--rpc {_q(rpc_url)} "
        f"--max-depth 8 --execution-timeout 90"
    )
    result = await run_shell(cmd, timeout=120)
    text = _format_shell(result, "mythril")
    if _is_tool_crash_output(text):
        return (
            f"[SKIP] Mythril crashed (broken install):\n{text[:600]}\n"
            "Try: pip uninstall mythril && pip install 'mythril==0.24.8' "
            "or use Python 3.10 for mythril."
        )
    if "not found" in text.lower():
        return "[SKIP] mythril binary missing after install"
    return text


def _manual_bytecode_inspection(bytecode_hex: str) -> str:
    """Heuristic review of raw bytecode (no external tools)."""
    raw = bytecode_hex.replace("0x", "").lower()
    if len(raw) < 4:
        return "[manual] bytecode too short"

    lines = [
        f"[manual] Bytecode size: {len(raw) // 2} bytes",
        "[manual] Opcode / pattern hints (heuristic):",
    ]
    found = 0
    for opcode, label in DANGEROUS_OPCODE_HINTS.items():
        count = raw.count(opcode)
        if count > 0:
            lines.append(f"  0x{opcode.upper()} ({label}): ~{count} occurrence(s)")
            found += 1

    selectors = list(dict.fromkeys(PUSH4_SELECTOR_RE.findall(raw)))[:8]
    if selectors:
        lines.append(f"[manual] PUSH4 selectors in bytecode: {', '.join('0x' + s for s in selectors)}")

    if "6080604052" in raw[:40]:
        lines.append("[manual] Starts with standard Solidity deploy preamble (6080604052)")

    if not found and not selectors:
        lines.append("[manual] No high-risk opcode hits in quick scan (not a clean bill of health)")

    return "\n".join(lines)


async def _run_cast_disassemble() -> str:
    import shutil

    if not shutil.which("cast"):
        return ""
    cmd = f"cast disassemble --help >/dev/null 2>&1 && cast disassemble {_q(BYTECODE_TMP)} 2>&1 | head -n 60"
    result = await run_shell(cmd, timeout=60)
    out = _format_shell(result, "cast")
    if _has_analyzable_content(out) and not _is_tool_crash_output(out):
        return f"\n--- cast disassemble (preview) ---\n{out}"
    return ""


async def _run_slither_if_source(address: str, *, user_id: int | None = None) -> str:
    """Run Slither if fetch_source left Solidity under OUT_DIR."""
    if not os.path.isdir(OUT_DIR):
        return ""
    sol_files = []
    for root, _, files in os.walk(OUT_DIR):
        for f in files:
            if f.endswith(".sol"):
                sol_files.append(os.path.join(root, f))
    if not sol_files:
        return ""

    target = slither_path(OUT_DIR)
    from tool_runner import run_slither_resilient

    out = await run_slither_resilient(OUT_DIR, target, stream=False)
    if out and "error" not in out.lower()[:80]:
        return out[:3000]
    return await run_tool("slither", {"path": target}, user_id=user_id)


def _best_analysis_input(
    decompiled: str,
    myth_out: str,
    sections: list[str],
) -> str:
    if _has_analyzable_content(decompiled):
        return decompiled
    if myth_out and _mythril_succeeded(myth_out):
        return myth_out
    manual_parts = [s for s in sections if "[manual]" in s or "4byte" in s.lower()]
    return "\n".join(manual_parts)[:6000]


async def _run_panoramix(bytecode_hex: str) -> tuple[str, str]:
    """Decompile with: python3 -m panoramix {bytecode_hex}"""
    if not _panoramix_available():
        return (
            "[SKIP] panoramix-decompiler not installed — "
            f"{sys.executable} -m pip install panoramix-decompiler",
            "",
        )

    attempts = [
        f"{_q(sys.executable)} -m panoramix {_q(bytecode_hex)}",
        f"{_q(sys.executable)} -m panoramix {_q(BYTECODE_TMP)}",
    ]
    last = ""
    for cmd in attempts:
        result = await run_shell(cmd, timeout=180)
        text = _format_shell(result, "panoramix")
        last = text
        if _has_analyzable_content(text) and not text.startswith("[SKIP]"):
            return text, text
    return last or "[panoramix] decompilation produced no output", ""


async def _resolve_4byte_selectors(bytecode_hex: str) -> str:
    """Decode function selectors via 4byte.directory API."""
    raw = bytecode_hex.replace("0x", "").lower()
    selectors = list(dict.fromkeys(PUSH4_SELECTOR_RE.findall(raw)))[:12]

    if not selectors:
        return "[4byte] No PUSH4 selectors found in bytecode"

    lines = ["[4byte.directory] Function selector hints:"]
    async with httpx.AsyncClient(timeout=15) as client:
        for sel in selectors:
            hex_sig = f"0x{sel}"
            try:
                r = await client.get(
                    "https://www.4byte.directory/api/v1/signatures/",
                    params={"hex_signature": hex_sig},
                )
                r.raise_for_status()
                data = r.json()
                results = data.get("results") or []
                if results:
                    names = ", ".join(
                        x.get("text_signature", "?") for x in results[:3]
                    )
                    lines.append(f"  {hex_sig} → {names}")
                else:
                    lines.append(f"  {hex_sig} → (unknown)")
            except Exception as exc:
                lines.append(f"  {hex_sig} → lookup failed: {exc}")

    return "\n".join(lines)


async def _ai_analyze_bytecode(
    address: str,
    decompiled_or_mythril: str,
    fourbyte_context: str,
    *,
    user_id: int,
) -> str:
    from ai_client import ask_simple

    prompt = (
        f"Contract address: {address}\n\n"
        f"Function selectors (4byte.directory):\n{fourbyte_context[:1500]}\n\n"
        f"Bytecode analysis output (mythril or decompiled):\n{decompiled_or_mythril[:4000]}\n\n"
        "Analyze this decompiled bytecode / mythril output for:\n"
        "- reentrancy\n"
        "- access control issues\n"
        "- integer overflow\n"
        "- logic bugs\n\n"
        "List each finding with severity (CRITICAL/HIGH/MEDIUM), "
        "affected function if known, and a short exploit scenario."
    )
    try:
        return await ask_simple(user_id, prompt)
    except Exception as exc:
        return f"[AI analysis failed] {exc}"


async def _fetch_etherscan(address: str) -> str:
    script = os.path.join(os.path.dirname(__file__), "tools", "python", "fetch_source.py")
    if not os.path.exists(script):
        return "[SKIP] fetch_source.py not found"

    import asyncio

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        script,
        address,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "ETHERSCAN_API_KEY": ETHERSCAN_KEY},
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
    combined = (stdout.decode("utf-8", errors="replace") or stderr.decode("utf-8", errors="replace")).strip()

    if proc.returncode == 0 and ("ok:" in combined or "saved:" in combined):
        return combined
    return f"[ETHERSCAN NOTOK] {combined[:800]}"


async def _fetch_bytecode(address: str, rpc_url: str) -> str:
    payload = {
        "jsonrpc": "2.0",
        "method": "eth_getCode",
        "params": [address, "latest"],
        "id": 1,
    }
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(rpc_url, json=payload)
            r.raise_for_status()
            return str(r.json().get("result", "0x"))
    except Exception as exc:
        log.warning("eth_getCode failed: %s", exc)
        return "0x"


def _myth_binary() -> str | None:
    import shutil
    from check_tools import ensure_path
    ensure_path()
    return shutil.which("myth")


def _panoramix_available() -> bool:
    try:
        import subprocess
        r = subprocess.run(
            [sys.executable, "-m", "panoramix", "--help"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return r.returncode == 0 or "panoramix" in (r.stdout + r.stderr).lower()
    except Exception:
        return False


def _is_tool_crash_output(text: str) -> bool:
    lower = (text or "").lower()
    return any(m in lower for m in MYTHRIL_FAIL_MARKERS)


def _mythril_succeeded(text: str) -> bool:
    if not text or text.startswith("[SKIP]"):
        return False
    if _is_tool_crash_output(text):
        return False
    lower = text.lower()
    if "not installed" in lower or "install failed" in lower:
        return False
    # Must look like actual findings, not a long traceback
    has_signal = (
        "issue" in lower
        or "vulnerability" in lower
        or "swc" in lower
        or "severity: high" in lower
        or "severity: medium" in lower
    )
    return has_signal and len(text) > 30


def _has_analyzable_content(text: str) -> bool:
    if not text or len(text) < 40:
        return False
    if text.startswith("[SKIP]") or text.startswith("[WARN]"):
        return False
    return True


def _pipeline_found_anything(text: str) -> bool:
    lower = text.lower()
    if any(x in lower for x in ("critical", "high", "medium", "swc-", "vulnerability", "reentrancy")):
        return True
    if "→" in text and "4byte" in lower:
        return True
    if "[manual]" in lower and "occurrence" in lower:
        return True
    if "slither" in lower and "detector" in lower:
        return True
    return False


def _q(value: str) -> str:
    import shlex
    return shlex.quote(str(value))


def _format_shell(result: dict[str, Any], tool: str) -> str:
    out = (result.get("output") or "").strip()
    err = (result.get("error") or "").strip()
    if out:
        return out[:3000]
    if err:
        return f"[{tool}] {err[:500]}"
    return f"[{tool}] no output (exit {result.get('exit_code')})"
