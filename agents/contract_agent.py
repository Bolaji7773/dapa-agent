"""Smart contract specialist — systematic skill audit + slither/forge/semgrep."""

from __future__ import annotations

import logging
import os
import re
import shlex
import shutil
import tempfile
from pathlib import Path

import monitor
from agents.base import AgentFinding, AgentResult, HuntContext
from ai_client import ai_chat
from contract_hunt import (
    contract_source_pipeline,
    _mythril_preflight,
    _run_mythril,
)
from path_utils import slither_path
from skills.pashov_loader import (
    build_contract_audit_system,
    load_pashov_skills as _load_pashov_skills,
)
from skills.smart_contract_skills import (
    AUDIT_LAYERS,
    SKILLS,
    grep_corpus,
    is_clean_ai_response,
    iter_skills,
    iter_skills_by_layer,
    resolve_search_root,
    skill_count,
)
from agents.contract_deep_analysis import run_deep_contract_layers
from tool_runner import (
    is_tool_output_unusable,
    read_repo_sol_sources,
    run_forge_pipeline,
    run_slither_resilient,
    semgrep_command,
    verified_run,
)

log = logging.getLogger("dapa.contract")

ECHIDNA_CONFIG = "/tmp/echidna.yaml"
# Fewer Telegram messages: layer headers + hits + summary only (not every "Hunting: …").
HUNT_VERBOSE_TELEGRAM = os.getenv("HUNT_VERBOSE_TELEGRAM", "false").lower() in (
    "1",
    "true",
    "yes",
)
# When true, skip DeepSeek per skill unless grep/slither hit (layers 5–6 always run AI).
SKILL_AI_ON_HIT_ONLY = os.getenv("SKILL_AI_ON_HIT_ONLY", "true").lower() in (
    "1",
    "true",
    "yes",
)
ALWAYS_AI_LAYERS = frozenset({5, 6})


def load_pashov_skills() -> str:
    """Load Pashov Audit Group markdown skills into AI context (max 8k chars)."""
    return _load_pashov_skills()
SKIP_GREP_DIRS = (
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
)


def _write_echidna_config(config_path: str) -> None:
    Path(config_path).write_text(
        "testMode: assertion\ntestLimit: 10000\n",
        encoding="utf-8",
    )


def _find_main_contract(repo_path: str) -> str | None:
    search_dirs = [Path(repo_path) / "src", Path(repo_path) / "contracts", Path(repo_path)]
    candidate: str | None = None
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for f in sorted(directory.rglob("*.sol")):
            if f.name.lower() == "console.sol":
                continue
            try:
                source = f.read_text(errors="ignore")
            except OSError:
                continue
            match = re.search(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\b", source)
            if match:
                return match.group(1)
            if not candidate:
                match = re.search(r"\binterface\s+([A-Za-z_][A-Za-z0-9_]*)\b", source)
                if match:
                    candidate = match.group(1)
                else:
                    match = re.search(r"\blibrary\s+([A-Za-z_][A-Za-z0-9_]*)\b", source)
                    if match:
                        candidate = match.group(1)
    return candidate


async def _stream_thought(ctx: HuntContext, message: str, *, to_user: bool = False) -> None:
    await monitor.step_thought("skill-audit", message)
    if to_user or HUNT_VERBOSE_TELEGRAM:
        await ctx.notify(message[:350])


def _build_audit_digest(
    stats: dict[str, Any],
    *,
    tool_lines: list[str] | None = None,
) -> str:
    """Human-readable summary when skill AI returns 0 issues."""
    lines = [
        "📊 *Hunt digest*",
        f"• Solidity: {stats.get('sol_files', 0)} files ({stats.get('corpus_chars', 0):,} chars)",
        f"• Skills: {stats.get('skills_audited', 0)} scanned | "
        f"{stats.get('grep_hit_skills', 0)} with grep hits | "
        f"{stats.get('ai_ran', 0)} AI reviews | {stats.get('skills_skipped_ai', 0)} AI-skipped",
        f"• Skill findings: {stats.get('skill_findings', 0)}",
        f"• Tool findings (pre-validation): {stats.get('tool_findings', 0)}",
    ]
    if stats.get("slither_snippet"):
        lines.append(f"• Slither excerpt:\n`{stats['slither_snippet'][:400]}`")
    if tool_lines:
        lines.append("• Tool highlights:")
        lines.extend(f"  - {t[:120]}" for t in tool_lines[:5])
    if stats.get("skill_findings", 0) == 0 and stats.get("grep_hit_skills", 0) == 0:
        lines.append(
            "⚠️ No grep pattern hits — check repo cloned correctly and contains `.sol` under `src/` or `contracts/`."
        )
    if not SKILL_AI_ON_HIT_ONLY:
        lines.append("ℹ️ `SKILL_AI_ON_HIT_ONLY=false` — full AI on all classes (slower, more tokens).")
    lines.append(
        "Zero validated findings ≠ secure. Review Slither/Semgrep output in monitor/debug."
    )
    return "\n".join(lines)


def _slither_snippet(text: str, limit: int = 500) -> str:
    for line in text.splitlines():
        low = line.lower()
        if any(k in low for k in ("high", "medium", "critical", "impact:")):
            return line.strip()[:limit]
    return ""


async def _stream_output(ctx: HuntContext, message: str) -> None:
    preview = message[:500]
    await monitor.step_thought("skill-output", preview)
    if ctx.send_user and len(message) > 120:
        await ctx.notify(f"📋 {preview[:300]}…")


async def _grep_pattern(
    repo_path: str,
    pattern: str,
    user_id: int,
) -> tuple[str, bool]:
    """Run grep on repo; empty is OK (no matches). Returns (output, ran_ok)."""
    root = resolve_search_root(repo_path)
    excludes = " ".join(f"--exclude-dir={d}" for d in SKIP_GREP_DIRS)
    cmd = (
        f"grep -rn -E {shlex.quote(pattern)} {shlex.quote(root)} "
        f"--include='*.sol' {excludes} 2>/dev/null | head -n 40 || true"
    )
    result = await verified_run(cmd, user_id=user_id, timeout=90)
    output = (result.get("output") or "").strip()
    unusable, _ = is_tool_output_unusable(output, result)
    if unusable and result.get("error"):
        return f"[grep unavailable] {result.get('error', '')[:200]}", False
    if not output:
        return "", True
    return output, True


async def _slither_detector(
    repo_path: str,
    detector: str,
    user_id: int,
) -> tuple[str, bool]:
    target = slither_path(repo_path)
    cmd = f"slither {shlex.quote(target)} --detect {shlex.quote(detector)} 2>&1 | head -n 80"
    result = await verified_run(cmd, user_id=user_id, timeout=180)
    output = (result.get("output") or "").strip()
    unusable, reason = is_tool_output_unusable(output, result)
    if unusable:
        return f"[slither {detector}] {reason or 'unavailable'}", False
    return output, True


def _skill_has_tool_evidence(grep_hits: list[str], slither_out: str) -> bool:
    if grep_hits:
        return True
    return bool(slither_out) and not slither_out.startswith("[slither")


def _should_run_skill_ai(skill: dict, grep_hits: list[str], slither_out: str) -> bool:
    layer = int(skill.get("layer", 6))
    if layer in ALWAYS_AI_LAYERS:
        return True
    if not SKILL_AI_ON_HIT_ONLY:
        return True
    return _skill_has_tool_evidence(grep_hits, slither_out)


async def audit_contract(
    ctx: HuntContext,
    repo_path: str,
    *,
    contract_address: str | None = None,
    code_corpus: str = "",
) -> tuple[list[AgentFinding], str]:
    """
    Hunt every vulnerability class in SKILLS, grouped by 7-layer architecture.
    Never skips a class. Never hunts randomly.
    Layer 7 (confidence) is applied by validator/judge after findings are collected.
    """
    findings: list[AgentFinding] = []
    log_parts: list[str] = []
    corpus = code_corpus
    skills_audited = 0
    skills_skipped_ai = 0
    grep_hit_skills = 0
    ai_ran = 0
    sol_paths: list[str] = []

    if not corpus and repo_path and os.path.isdir(repo_path):
        corpus, sol_paths = read_repo_sol_sources(repo_path)
        if corpus:
            try:
                from session import update_user_session

                update_user_session(
                    ctx.user_id,
                    repo_source_corpus=corpus,
                    repo_clone_path=repo_path,
                    local_path=repo_path,
                )
            except Exception:
                pass

    pashov_loaded = bool(_load_pashov_skills())
    audit_system = build_contract_audit_system()

    await _stream_thought(
        ctx,
        f"🔬 7-layer skill audit — {skill_count()} classes | "
        f"{len(sol_paths) or '?'} .sol files"
        + (f" | Pashov ✓" if pashov_loaded else "")
        + (f" | AI on-hit only" if SKILL_AI_ON_HIT_ONLY else " | full AI"),
        to_user=True,
    )
    if not corpus:
        await _stream_thought(
            ctx,
            "⚠️ No Solidity source read — clone/path may be wrong or repo has no .sol files.",
            to_user=True,
        )
    log_parts.append(audit_system[:2000])
    log_parts.append(f"\n---\nRepo: {repo_path}\n")

    for layer_num in sorted(AUDIT_LAYERS):
        if layer_num == 7:
            continue
        meta = AUDIT_LAYERS[layer_num]
        layer_skills = list(iter_skills_by_layer(layer_num))
        if not layer_skills:
            continue
        await _stream_thought(
            ctx,
            f"📐 Layer {layer_num}: {meta['name']} ({len(layer_skills)} skills)",
            to_user=True,
        )
        log_parts.append(f"\n## Layer {layer_num}: {meta['name']}\n")

        for skill_name, skill in layer_skills:
            ctx.check_cancel()
            swc = skill["swc"]
            layer = int(skill.get("layer", layer_num))
            label = f"{skill['name']} ({swc}) [L{layer}]"
            await _stream_thought(ctx, f"Hunting: {label}", to_user=False)

            grep_hits: list[str] = []
            for pattern in skill.get("grep_patterns", []):
                ctx.check_cancel()
                shell_out, _grep_ok = await _grep_pattern(repo_path, pattern, ctx.user_id)
                in_mem = grep_corpus(corpus, pattern) if corpus else ""
                combined = "\n".join(x for x in (shell_out, in_mem) if x).strip()
                if combined:
                    grep_hits.append(f"pattern `{pattern}`:\n{combined[:800]}")
                    await _stream_output(
                        ctx,
                        f"{skill_name} pattern hit ({pattern}):\n{combined[:500]}",
                    )

            slither_out = ""
            detector = skill.get("slither_detector")
            if detector:
                ctx.check_cancel()
                slither_out, slither_ok = await _slither_detector(
                    repo_path, detector, ctx.user_id,
                )
                if slither_out:
                    await _stream_output(ctx, f"{skill_name} slither:\n{slither_out[:1000]}")
                if not slither_ok and slither_out:
                    log_parts.append(f"[{skill_name}] slither note: {slither_out[:300]}")

            evidence = "\n\n".join(grep_hits)
            if slither_out and not slither_out.startswith("[slither"):
                evidence = f"{evidence}\n\n--- Slither ({detector}) ---\n{slither_out}".strip()

            skills_audited += 1
            if grep_hits or _skill_has_tool_evidence(grep_hits, slither_out):
                grep_hit_skills += 1
            if not _should_run_skill_ai(skill, grep_hits, slither_out):
                skills_skipped_ai += 1
                log_parts.append(
                    f"\n### {label}\n"
                    f"grep hits: {len(grep_hits)} | slither: {bool(slither_out)} | AI: skipped (no hits)\n"
                )
                continue

            corpus_excerpt = (corpus or "")[:6000]
            addr_line = f"Contract address: {contract_address}\n" if contract_address else ""

            ai_ran += 1
            ctx.check_cancel()
            try:
                ai_response, usage = await ai_chat(
                    messages=[{
                        "role": "user",
                        "content": (
                            f"Audit this codebase for **{skill['name']}** ({swc}).\n"
                            f"Severity if found: {skill['severity']}\n\n"
                            f"{skill['ask_ai'].strip()}\n\n"
                            f"{addr_line}"
                            f"Grep / tool hits:\n{evidence[:2500] or '(no pattern matches)'}\n\n"
                            f"Solidity source excerpt:\n{corpus_excerpt or '(no local .sol corpus)'}\n\n"
                            "Only report if you find a REAL issue with evidence above.\n"
                            "If nothing found respond with exactly: CLEAN"
                        ),
                    }],
                    system_prompt=audit_system,
                    max_tokens=1500,
                    thinking=True,
                )
                tokens = usage.get("total_tokens") if usage else None
                await monitor.ai_call(tokens)
            except Exception as exc:
                log.warning("Skill AI failed for %s: %s", skill_name, exc)
                log_parts.append(f"[{skill_name}] AI error: {exc}")
                continue

            log_parts.append(
                f"\n### {label}\n"
                f"grep hits: {len(grep_hits)} | slither: {bool(slither_out)}\n"
                f"AI: {ai_response[:500]}\n"
            )

            if is_clean_ai_response(ai_response):
                continue

            title = f"{skill['name']} — {swc}"
            findings.append(
                AgentFinding(
                    title=title,
                    severity=skill["severity"].upper(),
                    description=ai_response.strip(),
                    source_agent="contract_agent",
                    confidence=8 if skill["severity"] == "Critical" else 7,
                    raw_output=evidence[:2000],
                    references=f"{swc} — https://swcregistry.io",
                )
            )
            await _stream_output(ctx, f"⚠️ Finding [{skill_name}]: {ai_response[:400]}")

    stats = {
        "sol_files": len(sol_paths),
        "corpus_chars": len(corpus or ""),
        "skills_audited": skills_audited,
        "grep_hit_skills": grep_hit_skills,
        "ai_ran": ai_ran,
        "skills_skipped_ai": skills_skipped_ai,
        "skill_findings": len(findings),
    }
    ctx.hunt_stats["skill_audit"] = stats

    summary = (
        f"Skill audit complete: {len(findings)} finding(s); "
        f"{skills_audited} classes | {grep_hit_skills} with grep/slither hits | "
        f"{skills_skipped_ai} AI-skipped."
    )
    digest = _build_audit_digest(stats)
    await _stream_thought(ctx, summary, to_user=True)
    await _stream_thought(ctx, digest, to_user=True)
    log_parts.append(f"\n{summary}\n{digest}\n")

    return findings, "\n".join(log_parts)


def _parse_slither(output: str) -> list[AgentFinding]:
    findings: list[AgentFinding] = []
    for line in output.splitlines():
        lower = line.lower()
        if not any(
            k in lower
            for k in (
                "high",
                "medium",
                "critical",
                "impact: high",
                "impact: medium",
                "severity: high",
                "severity: medium",
            )
        ):
            continue
        if any(j in lower for j in ("informational", "optimization", "low impact", "low severity")):
            continue
        sev = "HIGH" if any(k in lower for k in ("high", "critical")) else "MEDIUM"
        swc = ""
        m = re.search(r"SWC-(\d+)", line, re.I)
        if m:
            swc = f"SWC-{m.group(1)}"
        findings.append(
            AgentFinding(
                title=line[:100],
                severity=sev,
                description=line,
                source_agent="contract_agent",
                raw_output=line,
                references=swc or "https://swcregistry.io",
            )
        )
    return findings[:20]


def _find_contract_import_path(repo_path: str, contract_name: str) -> str:
    """Relative import path for main contract under repo."""
    search_dirs = [Path(repo_path) / "src", Path(repo_path) / "contracts", Path(repo_path)]
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for f in directory.rglob("*.sol"):
            if f.name.lower() == f"{contract_name.lower()}.sol":
                rel = f.relative_to(Path(repo_path))
                return "./" + str(rel).replace("\\", "/")
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for f in directory.rglob("*.sol"):
            try:
                source = f.read_text(errors="ignore")
            except OSError:
                continue
            if re.search(rf"^\s*(contract|interface|library)\s+{re.escape(contract_name)}", source, re.MULTILINE):
                rel = f.relative_to(Path(repo_path))
                return "./" + str(rel).replace("\\", "/")
    fallback = Path(repo_path) / "contracts" / f"{contract_name}.sol"
    if fallback.is_file():
        rel = fallback.relative_to(Path(repo_path))
        return "./" + str(rel).replace("\\", "/")
    return f"./src/{contract_name}.sol"


async def _run_echidna(ctx: HuntContext, repo_path: str) -> str:
    """Generate EchidnaTest harness and fuzz after slither."""
    if not os.path.isfile(os.path.join(repo_path, "foundry.toml")):
        return "[echidna] skipped — not a Foundry project"
    if not shutil.which("echidna"):
        return "[echidna] skipped — binary not installed"

    main_contract = _find_main_contract(repo_path)
    if not main_contract:
        return "[echidna] skipped — no Solidity contract found in src/ or contracts/"

    temp_dir = tempfile.gettempdir()
    config_path = os.path.join(temp_dir, f"echidna-{ctx.user_id}.yaml")
    test_path = os.path.join(temp_dir, f"EchidnaTest-{ctx.user_id}.sol")
    _write_echidna_config(config_path)
    import_path = _find_contract_import_path(repo_path, main_contract)

    echidna_test = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import "{import_path}";

contract EchidnaTest is {main_contract} {{
    function echidna_balance_never_negative() public view returns (bool) {{
        return address(this).balance >= 0;
    }}
}}
"""
    try:
        Path(test_path).write_text(echidna_test, encoding="utf-8")
    except OSError as exc:
        return f"[echidna] could not write test file: {exc}"

    cmd = (
        f"echidna {shlex.quote(test_path)} "
        f"--contract EchidnaTest "
        f"--config {shlex.quote(config_path)} "
        f"--format text"
    )
    r = await verified_run(cmd, user_id=ctx.user_id, timeout=300)
    if r.get("ran") and r.get("output"):
        return f"$ {cmd}\n{r.get('output', '')[:3000]}"
    return f"[echidna failed] {r.get('error', 'unknown')}"


async def run(ctx: HuntContext) -> AgentResult:
    ctx.check_cancel()
    name = "contract_agent"
    ctx.active_agents.append(name)
    await ctx.notify("⛓ Contract agent: loading vulnerability skill toolkit…")

    parts: list[str] = []
    findings: list[AgentFinding] = []
    repo_path = ctx.local_path
    addr = ctx.contract_address

    if addr and not repo_path:
        parts.append(await contract_source_pipeline(addr, user_id=ctx.user_id))
        repo_path = repo_path or "/tmp/bounty-target/"

    if not repo_path or not os.path.isdir(repo_path):
        return AgentResult(
            agent_name=name,
            error="No contract source path — provide address with Etherscan or local repo",
        )

    corpus, _ = read_repo_sol_sources(repo_path)

    # --- Systematic skill-by-skill audit (primary) ---
    ctx.check_cancel()
    skill_findings, skill_log = await audit_contract(
        ctx,
        repo_path,
        contract_address=addr,
        code_corpus=corpus,
    )
    findings.extend(skill_findings)
    parts.append(skill_log)

    # --- Deep layers: storage, economic fuzz, NatSpec differential ---
    ctx.check_cancel()
    await ctx.notify("🔬 Deep layers: storage, economic fuzz, NatSpec diff…")
    deep_findings, deep_log = await run_deep_contract_layers(ctx, repo_path, corpus)
    findings.extend(deep_findings)
    parts.append(deep_log)

    # --- Broad toolchain (secondary confirmation) ---
    ctx.check_cancel()
    await ctx.notify("🔧 Running forge / slither / semgrep pipeline…")

    forge_out = await run_forge_pipeline(repo_path, user_id=ctx.user_id, stream=True)
    parts.append(forge_out)
    findings.extend(_parse_slither(forge_out))

    ctx.check_cancel()
    slither_out = await run_slither_resilient(
        repo_path, slither_path(repo_path), stream=True,
    )
    parts.append(slither_out)
    findings.extend(_parse_slither(slither_out))

    ctx.check_cancel()
    semgrep_cmd = semgrep_command(slither_path(repo_path))
    r = await verified_run(semgrep_cmd, user_id=ctx.user_id, timeout=180)
    if r.get("ran") and r.get("output"):
        parts.append(f"$ {semgrep_cmd}\n{r['output'][:2500]}")
        findings.extend(_parse_slither(r["output"]))

    if addr:
        rpc = os.getenv("ETH_RPC_URL", "https://eth-mainnet.public.blastapi.io")
        myth_ok, myth_note = await _mythril_preflight()
        if myth_ok:
            myth_out = await _run_mythril(addr, rpc)
            parts.append(myth_out)
            if myth_out and not myth_out.startswith("[SKIP]"):
                findings.extend(_parse_slither(myth_out))
        else:
            parts.append(
                f"[SKIP] Mythril unavailable ({myth_note[:200]}). "
                "Using Slither/Semgrep/Echidna on local source only."
            )

    ctx.check_cancel()
    echidna_out = await _run_echidna(ctx, repo_path)
    parts.append(echidna_out)
    if "failed" not in echidna_out.lower() and "assertion" in echidna_out.lower():
        findings.append(
            AgentFinding(
                title="Echidna fuzzer findings",
                severity="HIGH",
                description=echidna_out[:2000],
                source_agent="contract_agent",
                references="SWC — property violation / assertion failure",
            )
        )

    slither_snip = _slither_snippet("\n".join(parts))
    skill_stats = ctx.hunt_stats.get("skill_audit", {})
    skill_stats["tool_findings"] = len(findings) - skill_stats.get("skill_findings", 0)
    skill_stats["slither_snippet"] = slither_snip
    ctx.hunt_stats["contract"] = skill_stats
    ctx.hunt_stats["audit_digest"] = _build_audit_digest(
        skill_stats,
        tool_lines=[f.title for f in findings[:8]],
    )

    if not findings:
        await ctx.notify(
            "✅ Skill + tool pass done — no issues flagged yet. "
            "Running validation on any Slither/Semgrep hits…"
        )

    return AgentResult(
        agent_name=name,
        findings=findings,
        raw_output="\n\n".join(parts),
    )
