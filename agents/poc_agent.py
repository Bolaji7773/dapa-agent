"""PoC generator — Foundry tests or Python exploit scripts with optional forge verify."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import shutil
from pathlib import Path

from agents.base import AgentFinding, AgentResult, HuntContext
from ai_client import ask_simple
from tool_runner import verified_run

log = logging.getLogger("dapa.poc")

POC_VERIFY = os.getenv("DAPA_POC_VERIFY", "true").lower() in ("1", "true", "yes")

POC_PROMPT = """You are a security PoC engineer.
Generate a RUNNABLE proof of concept for this finding.
Use Foundry/Solidity if it's a smart contract bug, else Python or curl.
Output ONLY the code block with brief setup comments.
Reference SWC/OWASP where relevant.
For Foundry: use forge-std/Test.sol, a testExploit() or testPoC() function, and realistic setup."""


def _needs_smart_contract_poc(finding: AgentFinding) -> bool:
    if finding.source_agent == "contract_agent":
        return True
    if finding.references and "swc" in finding.references.lower():
        return True
    title = finding.title.lower() if finding.title else ""
    raw = (finding.raw_output or "").lower()
    if any(
        keyword in title
        for keyword in (
            "reentrancy",
            "overflow",
            "underflow",
            "tx.origin",
            "delegatecall",
            "msg.sender",
            "approve",
            "invariant",
            "oracle",
            "proxy",
        )
    ):
        return True
    if any(
        keyword in raw
        for keyword in ("contract", "solidity", "function", "modifier", "owner", "balance")
    ):
        return True
    return False


def _strip_fences(text: str) -> str:
    text = text.strip()
    text = re.sub(r"^```\w*\n?", "", text)
    text = re.sub(r"\n?```$", "", text)
    return text.strip()


def _build_poc_prompt(ctx: HuntContext, finding: AgentFinding) -> str:
    mode = (
        "Use Foundry/Solidity if it is a smart contract bug."
        if _needs_smart_contract_poc(finding)
        else "Use Python or curl if it is not a smart contract bug."
    )
    return (
        f"{POC_PROMPT}\n\n"
        f"POC_MODE: {mode}\n"
        f"RETURN only runnable code without markdown fences unless the language requires them.\n\n"
        f"TARGET: {ctx.target}\n"
        f"FINDING: {finding.title}\n"
        f"SEVERITY: {finding.severity}\n"
        f"DESCRIPTION:\n{finding.description}\n"
        f"RAW:\n{finding.raw_output[:1500]}"
    )


async def _verify_forge_poc(
    ctx: HuntContext,
    poc_code: str,
    finding: AgentFinding,
) -> str:
    """Write PoC to test/ and run forge test if Foundry project."""
    if not POC_VERIFY:
        return "[poc verify] disabled (DAPA_POC_VERIFY=false)"

    repo = ctx.local_path
    if not repo or not os.path.isdir(repo):
        return "[poc verify] skipped — no local Foundry repo"

    if not os.path.isfile(os.path.join(repo, "foundry.toml")):
        return "[poc verify] skipped — not a Foundry project"

    if not shutil.which("forge"):
        return "[poc verify] skipped — forge not installed"

    if not _needs_smart_contract_poc(finding):
        return "[poc verify] skipped — non-contract finding"

    code = _strip_fences(poc_code)
    if "pragma solidity" not in code:
        code = (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            'import "forge-std/Test.sol";\n\n'
            + code
        )

    digest = hashlib.sha256(finding.title.encode()).hexdigest()[:8]
    test_dir = Path(repo) / "test"
    test_dir.mkdir(parents=True, exist_ok=True)
    poc_path = test_dir / f"DapaPoC_{digest}.t.sol"

    if "contract " not in code:
        code = (
            f"{code}\n\ncontract DapaPoCTest is Test {{\n"
            f"    function testExploit() public {{\n"
            f"        // generated PoC body above\n"
            f"    }}\n}}\n"
        )

    try:
        poc_path.write_text(code, encoding="utf-8")
    except OSError as exc:
        return f"[poc verify] write failed: {exc}"

    rel = str(poc_path.relative_to(Path(repo))).replace("\\", "/")
    cmd = (
        f"cd {shlex.quote(repo)} && "
        f"forge test --match-path {shlex.quote(rel)} -vvv 2>&1 | tail -n 50"
    )

    result = await verified_run(cmd, user_id=ctx.user_id, timeout=240)
    output = (result.get("output") or "").strip()
    if not output:
        return "[poc verify] forge produced no output"

    status = "compiled" if "compiler run successful" in output.lower() else "ran"
    if "passed" in output.lower() and "failed" not in output.lower():
        status = "PASSED"
    elif "failed" in output.lower() or "revert" in output.lower():
        status = "FAILED (may prove exploit or setup error)"

    return (
        f"[poc verify] {status}\n"
        f"File: {poc_path}\n"
        f"$ forge test\n{output[:2000]}"
    )


async def run(ctx: HuntContext, finding: AgentFinding) -> AgentResult:
    ctx.check_cancel()
    name = "poc_agent"
    ctx.active_agents.append(name)

    prompt = _build_poc_prompt(ctx, finding)
    poc = await ask_simple(ctx.user_id, prompt)
    if not poc:
        poc = "No PoC generated."
    else:
        poc = _strip_fences(poc)

    verify_note = ""
    if _needs_smart_contract_poc(finding):
        try:
            verify_note = await _verify_forge_poc(ctx, poc, finding)
        except Exception as exc:
            verify_note = f"[poc verify] error: {exc}"
            log.warning("PoC verify failed: %s", exc)

    if verify_note:
        poc = f"{poc}\n\n---\n{verify_note}"

    finding.poc = poc
    return AgentResult(agent_name=name, findings=[finding], raw_output=poc)
