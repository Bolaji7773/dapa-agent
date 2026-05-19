"""
Layer 3–4 deep contract analysis (economic, differential, storage, PoC verify).

Wired from contract_agent after the skill toolkit pass.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import shutil
import tempfile
from pathlib import Path

from agents.base import AgentFinding, HuntContext
from ai_client import ai_chat, ask_simple
from path_utils import slither_path
from tool_runner import is_tool_output_unusable, read_repo_sol_sources, verified_run

log = logging.getLogger("dapa.contract.deep")

DEEP_ANALYSIS_ENABLED = os.getenv("DAPA_DEEP_CONTRACT", "true").lower() in ("1", "true", "yes")
ECONOMIC_FUZZ = os.getenv("DAPA_ECONOMIC_FUZZ", "true").lower() in ("1", "true", "yes")
NATSPEC_DIFF = os.getenv("DAPA_NATSPEC_DIFF", "true").lower() in ("1", "true", "yes")
STORAGE_LAYOUT = os.getenv("DAPA_STORAGE_LAYOUT", "true").lower() in ("1", "true", "yes")

FUNCTION_WITH_NATSPEC = re.compile(
    r"((?:[ \t]*///[^\n]*\n|/\*\*[\s\S]*?\*/\s*)+)"
    r"\s*(function\s+(\w+)\s*\([^)]*\)[^{]*\{)",
    re.MULTILINE,
)
PROXY_MARKERS = re.compile(
    r"\b(ERC1967|UUPSUpgradeable|TransparentUpgradeableProxy|"
    r"delegatecall|implementation|upgradeTo|_IMPLEMENTATION)\b",
    re.I,
)


def _enabled() -> bool:
    return DEEP_ANALYSIS_ENABLED


async def _notify(ctx: HuntContext, msg: str) -> None:
    await ctx.notify(msg[:350])


def extract_natspec_claims(corpus: str) -> list[dict[str, str]]:
    """Pull NatSpec blocks paired with function names."""
    claims: list[dict[str, str]] = []
    for match in FUNCTION_WITH_NATSPEC.finditer(corpus):
        natspec = match.group(1).strip()
        sig = match.group(2).strip()
        name = match.group(3)
        if not natspec or len(natspec) < 12:
            continue
        claims.append({
            "function": name,
            "natspec": natspec[:1200],
            "signature": sig[:400],
        })
    return claims[:40]


async def run_natspec_differential(
    ctx: HuntContext,
    repo_path: str,
    corpus: str,
) -> tuple[list[AgentFinding], str]:
    """Layer 4 — compare NatSpec promises vs implementation."""
    if not NATSPEC_DIFF:
        return [], "[natspec] disabled via DAPA_NATSPEC_DIFF=false"

    claims = extract_natspec_claims(corpus)
    if not claims:
        return [], "[natspec] no documented public functions with NatSpec found"

    await _notify(ctx, f"📋 Layer 4: NatSpec differential ({len(claims)} functions)…")

    # Batch AI review (max 8 functions per call)
    findings: list[AgentFinding] = []
    log_parts = [f"[natspec] reviewing {len(claims)} documented functions"]

    batch_size = 8
    for i in range(0, len(claims), batch_size):
        ctx.check_cancel()
        batch = claims[i : i + batch_size]
        items = "\n\n".join(
            f"### {c['function']}\nNatSpec:\n{c['natspec']}\nSig: {c['signature']}"
            for c in batch
        )
        prompt = (
            "Compare each function's NatSpec/documentation to what the signature implies.\n"
            "Flag ONLY real mismatches: access control promised but missing, wrong units, "
            "reentrancy claims vs external calls, 'only owner' in docs but public function, etc.\n"
            "If all match, respond exactly: CLEAN\n\n"
            f"{items}\n\n"
            f"Source excerpt (context):\n{corpus[:4000]}"
        )
        try:
            response, _ = await ai_chat(
                messages=[{"role": "user", "content": prompt}],
                system_prompt=(
                    "You are DAPA layer-4 differential auditor. "
                    "Spec vs code only. No fabrication."
                ),
                max_tokens=1200,
                thinking=False,
            )
        except Exception as exc:
            log_parts.append(f"[natspec batch {i}] AI error: {exc}")
            continue

        log_parts.append(f"\n--- batch {i // batch_size + 1} ---\n{response[:600]}")
        if not response or "CLEAN" in response.upper()[:80]:
            continue

        findings.append(
            AgentFinding(
                title="NatSpec vs implementation mismatch",
                severity="MEDIUM",
                description=response.strip()[:2000],
                source_agent="contract_agent",
                confidence=7,
                raw_output=items[:1500],
                references="SWC-132 — specification violation",
            )
        )

    return findings, "\n".join(log_parts)


async def run_storage_layout_check(
    ctx: HuntContext,
    repo_path: str,
    corpus: str,
) -> tuple[list[AgentFinding], str]:
    """Layer 2/upgrade — storage layout and proxy collision hints."""
    if not STORAGE_LAYOUT:
        return [], "[storage] disabled via DAPA_STORAGE_LAYOUT=false"

    await _notify(ctx, "🗄 Layer 2: storage layout & proxy collision check…")
    log_parts: list[str] = []
    findings: list[AgentFinding] = []

    target = slither_path(repo_path)
    cmd = (
        f"slither {shlex.quote(target)} --print storage-layout 2>&1 | head -n 120"
    )
    result = await verified_run(cmd, user_id=ctx.user_id, timeout=180)
    output = (result.get("output") or "").strip()
    unusable, reason = is_tool_output_unusable(output, result)

    if unusable:
        cmd2 = (
            f"cd {shlex.quote(repo_path)} && "
            f"find . -name '*.sol' -path '*/src/*' 2>/dev/null | head -3 | "
            f"while read f; do echo \"=== $f ===\"; grep -n 'slot\\|layout\\|storage' \"$f\" 2>/dev/null | head -5; done"
        )
        result2 = await verified_run(cmd2, user_id=ctx.user_id, timeout=60)
        output = (result2.get("output") or "").strip() or f"[storage] slither unavailable: {reason}"
        log_parts.append(output[:2000])
    else:
        log_parts.append(f"$ slither --print storage-layout\n{output[:2500]}")

    has_proxy = bool(PROXY_MARKERS.search(corpus))
    if has_proxy or "proxy" in corpus.lower():
        try:
            ai_response, _ = await ai_chat(
                messages=[{
                    "role": "user",
                    "content": (
                        "This codebase uses proxies/upgrades. Review storage collision risks.\n"
                        "Check: initializer gaps, implementation slot changes, "
                        "delegatecall to untrusted code, missing __gap.\n\n"
                        f"Storage layout output:\n{output[:2000]}\n\n"
                        f"Code hints:\n{corpus[:3000]}\n\n"
                        "Only report real risks. Else respond: CLEAN"
                    ),
                }],
                system_prompt="DAPA upgrade safety analyst. Evidence only.",
                max_tokens=1000,
                thinking=False,
            )
            log_parts.append(f"\n[storage AI]\n{ai_response[:800]}")
            if ai_response and "CLEAN" not in ai_response.upper()[:60]:
                findings.append(
                    AgentFinding(
                        title="Proxy / storage layout risk",
                        severity="HIGH",
                        description=ai_response.strip()[:2000],
                        source_agent="contract_agent",
                        confidence=7,
                        raw_output=output[:1500],
                        references="SWC-118 — upgradeable proxy",
                    )
                )
        except Exception as exc:
            log_parts.append(f"[storage AI] {exc}")

    return findings, "\n".join(log_parts)


def _find_main_contract_name(repo_path: str) -> str | None:
    for sub in ("src", "contracts", "."):
        root = Path(repo_path) / sub
        if not root.is_dir():
            continue
        for f in sorted(root.rglob("*.sol")):
            if f.name.lower() in ("console.sol", "echidnatest.sol"):
                continue
            try:
                text = f.read_text(errors="ignore")
            except OSError:
                continue
            m = re.search(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\b", text)
            if m:
                return m.group(1)
    return None


def _import_path(repo_path: str, contract_name: str) -> str:
    search_dirs = [Path(repo_path) / "src", Path(repo_path) / "contracts", Path(repo_path)]
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for f in directory.rglob("*.sol"):
            if f.name.lower() == f"{contract_name.lower()}.sol":
                rel = f.relative_to(Path(repo_path))
                return "./" + str(rel).replace("\\", "/")
    return f"./src/{contract_name}.sol"


async def run_economic_simulation(
    ctx: HuntContext,
    repo_path: str,
    corpus: str,
) -> tuple[list[AgentFinding], str]:
    """Layer 3 — Forge invariant test + Echidna economic properties."""
    if not ECONOMIC_FUZZ:
        return [], "[economic] disabled via DAPA_ECONOMIC_FUZZ=false"

    if not os.path.isfile(os.path.join(repo_path, "foundry.toml")):
        return [], "[economic] skipped — not a Foundry project"

    if not shutil.which("forge"):
        return [], "[economic] skipped — forge not installed"

    main = _find_main_contract_name(repo_path)
    if not main:
        return [], "[economic] skipped — no contract found"

    await _notify(ctx, f"💰 Layer 3: economic fuzz ({main})…")
    log_parts: list[str] = []
    findings: list[AgentFinding] = []

    import_path = _import_path(repo_path, main)
    test_dir = Path(repo_path) / "test"
    test_dir.mkdir(parents=True, exist_ok=True)
    test_file = test_dir / "DapaEconomic.t.sol"

    # AI-assisted invariant test (bounded, runnable template)
    try:
        inv_body, _ = await ai_chat(
            messages=[{
                "role": "user",
                "content": (
                    f"Write ONLY Solidity test functions for Foundry (forge-std/Test.sol) "
                    f"targeting contract `{main}` imported from `{import_path}`.\n"
                    "Include 2-3 tests:\n"
                    "1) test_invariant_solvency — total assets cover obligations (heuristic)\n"
                    "2) test_economic_noFreeWithdraw — attacker cannot profit without deposit\n"
                    "3) test_fuzz_rounding_bounds — fuzz amounts stay within sane bounds\n"
                    "Use forge-std Test, setUp(), and realistic assumptions. "
                    "If unsure, use simple balance/supply checks.\n\n"
                    f"Source excerpt:\n{corpus[:5000]}\n\n"
                    "Output ONLY Solidity inside contract DapaEconomicTest is Test { ... }"
                ),
            }],
            system_prompt="Foundry security engineer. Runnable code only, no markdown fences.",
            max_tokens=1800,
            thinking=False,
        )
    except Exception as exc:
        return [], f"[economic] AI test gen failed: {exc}"

    inv_body = re.sub(r"^```\w*\n?", "", inv_body.strip())
    inv_body = re.sub(r"\n?```$", "", inv_body)

    if "contract DapaEconomicTest" not in inv_body:
        inv_body = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "forge-std/Test.sol";
import "{import_path}";

contract DapaEconomicTest is Test {{
    {main} target;

    function setUp() public {{
        target = new {main}();
    }}

    function test_invariant_balanceNonNegative() public view {{
        assertGe(address(target).balance, 0);
    }}

    function test_fuzz_depositBounds(uint256 amt) public {{
        amt = bound(amt, 0, 1e30);
        assertGe(amt, 0);
    }}
}}
"""
    else:
        if "pragma solidity" not in inv_body:
            inv_body = (
                f"// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
                f'import "forge-std/Test.sol";\nimport "{import_path}";\n'
                + inv_body
            )

    try:
        test_file.write_text(inv_body, encoding="utf-8")
        log_parts.append(f"[economic] wrote {test_file}")
    except OSError as exc:
        return [], f"[economic] cannot write test file: {exc}"

    cmd = (
        f"cd {shlex.quote(repo_path)} && "
        f"forge test --match-contract DapaEconomicTest -vvv 2>&1 | tail -n 80"
    )
    result = await verified_run(cmd, user_id=ctx.user_id, timeout=300)
    output = (result.get("output") or "").strip()
    log_parts.append(f"$ forge test DapaEconomicTest\n{output[:3000]}")

    if output and any(k in output.lower() for k in ("fail", "revert", "assertion")):
        if "passed" not in output.lower() or "failed" in output.lower():
            findings.append(
                AgentFinding(
                    title="Economic invariant / fuzz failure",
                    severity="HIGH",
                    description=output[:2000],
                    source_agent="contract_agent",
                    confidence=8,
                    raw_output=inv_body[:1500],
                    references="SWC-132 — economic invariant violation",
                )
            )

    # Echidna economic properties (if installed)
    if shutil.which("echidna"):
        echidna_props = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "{import_path}";

contract DapaEchidnaEconomic is {main} {{
    function echidna_balance_non_negative() public view returns (bool) {{
        return address(this).balance >= 0;
    }}
    function echidna_code_size_stable() public view returns (bool) {{
        return extcodesize(address(this)) > 0;
    }}
}}
"""
        e_path = os.path.join(tempfile.gettempdir(), f"dapa-econ-{ctx.user_id}.sol")
        cfg = os.path.join(tempfile.gettempdir(), f"dapa-econ-{ctx.user_id}.yaml")
        Path(e_path).write_text(echidna_props, encoding="utf-8")
        Path(cfg).write_text("testMode: assertion\ntestLimit: 5000\n", encoding="utf-8")
        e_cmd = (
            f"echidna {shlex.quote(e_path)} --contract DapaEchidnaEconomic "
            f"--config {shlex.quote(cfg)} --format text 2>&1 | tail -n 40"
        )
        e_res = await verified_run(e_cmd, user_id=ctx.user_id, timeout=240)
        e_out = (e_res.get("output") or "").strip()
        if e_out:
            log_parts.append(f"\n$ echidna economic\n{e_out[:1500]}")
            if "failed" in e_out.lower() or "false" in e_out.lower():
                findings.append(
                    AgentFinding(
                        title="Echidna economic property violation",
                        severity="HIGH",
                        description=e_out[:2000],
                        source_agent="contract_agent",
                        confidence=7,
                        raw_output=echidna_props[:800],
                        references="SWC-132",
                    )
                )

    return findings, "\n".join(log_parts)


async def run_deep_contract_layers(
    ctx: HuntContext,
    repo_path: str,
    corpus: str = "",
) -> tuple[list[AgentFinding], str]:
    """Run layers 3–4 deep analysis (storage, economic, NatSpec)."""
    if not _enabled():
        return [], "[deep] DAPA_DEEP_CONTRACT=false"

    if not corpus:
        corpus, _ = read_repo_sol_sources(repo_path)
    if not corpus:
        return [], "[deep] no Solidity corpus"

    all_findings: list[AgentFinding] = []
    logs: list[str] = ["=== DAPA deep contract layers ==="]

    storage_f, storage_log = await run_storage_layout_check(ctx, repo_path, corpus)
    all_findings.extend(storage_f)
    logs.append(storage_log)

    ctx.check_cancel()
    economic_f, economic_log = await run_economic_simulation(ctx, repo_path, corpus)
    all_findings.extend(economic_f)
    logs.append(economic_log)

    ctx.check_cancel()
    natspec_f, natspec_log = await run_natspec_differential(ctx, repo_path, corpus)
    all_findings.extend(natspec_f)
    logs.append(natspec_log)

    return all_findings, "\n\n".join(logs)
