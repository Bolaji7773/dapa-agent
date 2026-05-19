"""Coordinator — routes targets to specialist agents and aggregates results."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import monitor
from agents import (
    api_agent,
    base,
    code_agent,
    contract_agent,
    js_agent,
    poc_agent,
    recon_agent,
    report_agent,
    web_agent,
)
from asset_inventory import inventory_summary, save_recon
from debug_stream import stream as debug_stream
import db
from hunt_control import clear_hunt, register_hunt, set_active_agents
from repo_manager import ensure_repo_for_hunt, is_github_url, release_repo_clone
from repo_utils import repo_has_solidity
from scope_engine import ScopeEngine, target_domain
import validator
from session import add_finding, get_user_session, update_user_session

log = logging.getLogger("dapa.coordinator")


def _target_kind(ctx: base.HuntContext) -> str:
    if ctx.github_url or ctx.hunt_type == "repo":
        return "repo"
    if ctx.contract_address or ctx.hunt_type == "contract":
        return "contract"
    if ctx.hunt_type in ("web", "recon") or ctx.target.startswith("http"):
        return "web"
    if ctx.local_path:
        return "code"
    return "web"


def _should_run_contract_agent(ctx: base.HuntContext, kind: str) -> bool:
    """Avoid contract_agent on repos with no Solidity."""
    if kind == "contract" or ctx.contract_address:
        return True
    if ctx.local_path and repo_has_solidity(ctx.local_path):
        return True
    if ctx.github_url:
        return True
    return False


async def _validate_and_store(
    ctx: base.HuntContext,
    finding: base.AgentFinding,
    dedup: validator.FindingDeduplicator,
) -> base.AgentFinding | None:
    fd = validator.finding_to_dedup_dict(
        finding.title,
        finding.description,
        location=(finding.raw_output or finding.description)[:50],
    )
    if dedup.is_duplicate(fd):
        await debug_stream(
            ctx.bot,
            "thought",
            f"[DUPLICATE] skipped: {finding.title[:60]}",
        )
        return None

    raw = f"[{finding.severity}] {finding.title}\n{finding.description}"
    validated = await validator.check(
        raw, ctx.contract_address, user_id=ctx.user_id,
    )
    if validated.discarded or validated.confidence < validator.CONFIDENCE_THRESHOLD:
        if ctx.session_id:
            await db.save_discarded(
                ctx.session_id,
                validated.title,
                validated.discard_reason or "low confidence",
            )
        await monitor.discarded(
            validated.title, validated.confidence, validated.discard_reason,
        )
        return None

    finding.confidence = validated.confidence
    finding.title = validated.title
    finding.description = validated.description[:2000]

    if ctx.session_id:
        await db.save_finding(
            ctx.session_id,
            finding.title,
            finding.severity,
            finding.confidence,
            finding.description,
            finding.poc,
        )

    if ctx.send_user:
        await ctx.send_user(
            f"✅ *Validated finding* ({finding.confidence}/10)\n{finding.title}"
        )
    return finding


async def run_coordinated_hunt(
    user_id: int,
    target: str,
    hunt_type: str,
    send_user=None,
    bot=None,
    *,
    local_path: str | None = None,
    contract_address: str | None = None,
    github_url: str | None = None,
    prefetch: str = "",
) -> str:
    """Main entry — bot.py and router call this instead of agent_loop."""
    cancel_ev = await register_hunt(user_id)
    session_id = await db.create_session(user_id, target, status="running")

    ctx = base.HuntContext(
        user_id=user_id,
        target=target,
        hunt_type=hunt_type,
        session_id=session_id,
        local_path=local_path,
        contract_address=contract_address,
        github_url=github_url,
        bot=bot,
        send_user=send_user,
        cancel_event=cancel_ev,
        prefetch=prefetch,
    )

    update_user_session(
        user_id,
        target=target,
        hunt_type=hunt_type,
        hunting=True,
        local_path=local_path,
        contract_address=contract_address,
        last_real_tool_output=bool(prefetch),
        asset_inventory=None,
    )

    await monitor.hunt_started(target, hunt_type, local_path)
    await debug_stream(bot, "thought", f"Coordinator started | kind={_target_kind(ctx)}")

    validator.reset_deduplicator(user_id)
    dedup = validator.get_deduplicator(user_id)

    user_provided_local = bool(local_path and os.path.isdir(local_path))

    # Clone GitHub repo from chat when needed (shared by all agents)
    gh_url = github_url or (target if is_github_url(target) else None)
    if gh_url or hunt_type == "repo" or (hunt_type == "contract" and gh_url):
        repo_path, clone_msg = await ensure_repo_for_hunt(
            user_id,
            gh_url or github_url,
            local_path if user_provided_local and not gh_url else None,
        )
        if repo_path:
            ctx.local_path = repo_path
            ctx.github_url = gh_url or github_url or target
            local_path = repo_path
            update_user_session(user_id, local_path=repo_path, github_url=ctx.github_url)
            if send_user:
                await send_user(clone_msg)
            await debug_stream(bot, "output", clone_msg, step="clone")
        elif gh_url and not user_provided_local:
            update_user_session(user_id, hunting=False)
            return f"❌ Could not clone repository.\n{clone_msg}"

    if send_user:
        await send_user(f"🔍 Multi-agent hunt on `{target}`…")

    kind = _target_kind(ctx)
    validated_findings: list[base.AgentFinding] = []
    agent_outputs: list[str] = []
    candidate_count = 0
    discarded_count = 0

    try:
        recon_result = None

        if kind in ("web", "recon"):
            await set_active_agents(user_id, ["recon_agent"])
            _, recon_result = await recon_agent.run(ctx)
            ctx.check_cancel()

            domain = target_domain(ctx.target)
            if recon_result and domain:
                scope = ScopeEngine(allowed_domains=[domain])
                recon_result.live_urls = scope.filter_urls(recon_result.live_urls)
                save_recon(user_id, recon_result)
                await debug_stream(
                    bot,
                    "thought",
                    f"Scope filter: {len(recon_result.live_urls)} URLs | "
                    f"{inventory_summary(user_id)}",
                )

        jobs: list[tuple[str, Any]] = []

        if kind in ("web", "recon"):
            base_url = (
                recon_result.live_urls[0]
                if recon_result and recon_result.live_urls
                else (
                    ctx.target
                    if ctx.target.startswith("http")
                    else f"https://{target_domain(ctx.target)}"
                )
            )
            jobs.append(("js_agent", js_agent.run(ctx, recon_result)))
            jobs.append(("api_agent", api_agent.run(ctx, base_url)))
            jobs.append(("web_agent", web_agent.run(ctx, recon_result)))

        if _should_run_contract_agent(ctx, kind):
            jobs.append(("contract_agent", contract_agent.run(ctx)))

        if kind in ("repo", "code") or github_url:
            jobs.append(("code_agent", code_agent.run(ctx)))

        if not jobs:
            jobs.append(("recon_agent", recon_agent.run(ctx)))

        names = [n for n, _ in jobs]
        await set_active_agents(user_id, names)
        results_raw = await asyncio.gather(
            *[coro for _, coro in jobs], return_exceptions=True,
        )

        ctx.check_cancel()

        for (agent_name, _), raw in zip(jobs, results_raw):
            if isinstance(raw, Exception):
                agent_outputs.append(f"[{agent_name} error] {raw}")
                continue
            if agent_name == "recon_agent":
                _, recon_data = raw
                if getattr(recon_data, "raw_output", None):
                    agent_outputs.append(recon_data.raw_output[:4000])
                continue
            result: base.AgentResult = raw
            if result.raw_output:
                agent_outputs.append(f"=== {agent_name} ===\n{result.raw_output[:4000]}")
            if result.error:
                agent_outputs.append(f"[{agent_name}] {result.error}")
            for f in result.findings:
                candidate_count += 1
                vf = await _validate_and_store(ctx, f, dedup)
                if vf:
                    validated_findings.append(vf)
                else:
                    discarded_count += 1

        ctx.hunt_stats["candidates"] = candidate_count
        ctx.hunt_stats["discarded"] = discarded_count

        if agent_outputs:
            await debug_stream(bot, "output", "\n\n".join(agent_outputs)[:4000], step="agent-results")

        ctx.check_cancel()

        high = sorted(
            validated_findings,
            key=lambda f: (
                0 if f.severity.upper() == "CRITICAL" else
                1 if f.severity.upper() == "HIGH" else 2
            ),
        )[:5]
        for f in high:
            ctx.check_cancel()
            poc_res = await poc_agent.run(ctx, f)
            if poc_res.findings:
                f.poc = poc_res.findings[0].poc

        if send_user and not validated_findings and ctx.hunt_stats.get("audit_digest"):
            await send_user(ctx.hunt_stats["audit_digest"])

        report_res = await report_agent.run(ctx, validated_findings)
        final_report = report_res.raw_output

        await db.update_session_status(session_id, "completed")
        update_user_session(user_id, hunting=False)
        add_finding(user_id, {"target": target, "report": final_report})

        await debug_stream(bot, "done", final_report[:500])
        await monitor.hunt_done(f"{len(validated_findings)} validated findings")
        return final_report

    except asyncio.CancelledError:
        await db.update_session_status(session_id, "stopped")
        update_user_session(user_id, hunting=False)
        msg = "🛑 Hunt stopped."
        await monitor.hunt_done(msg)
        return msg
    except Exception as exc:
        log.exception("Coordinator failed")
        await db.update_session_status(session_id, "failed")
        update_user_session(user_id, hunting=False)
        return f"❌ Hunt failed: {exc}"
    finally:
        if ctx.github_url and not user_provided_local:
            cleanup_msg = release_repo_clone(user_id)
            await debug_stream(bot, "thought", cleanup_msg, step="cleanup")
        validator.reset_deduplicator(user_id)
        await clear_hunt(user_id)


async def generate_report_file(
    user_id: int,
    target: str | None = None,
) -> tuple[str, Any]:
    """Build report from session findings and return (text, path)."""
    session = get_user_session(user_id)
    t = target or session.get("target") or "unknown"
    history = await db.get_history(user_id, limit=20)
    findings: list[base.AgentFinding] = []
    for row in history:
        findings.append(
            base.AgentFinding(
                title=row.get("title", "Finding"),
                severity=row.get("severity", "MEDIUM"),
                description=row.get("description", ""),
                source_agent="database",
                confidence=row.get("confidence", 7),
                poc=row.get("poc", ""),
            )
        )
    if not findings:
        findings = [
            base.AgentFinding(
                title="Session summary",
                severity="INFO",
                description=str(session.get("findings", []))[:2000],
                source_agent="session",
            )
        ]
    ctx = base.HuntContext(user_id=user_id, target=t, hunt_type="report")
    report_res = await report_agent.run(ctx, findings)
    path = report_agent.write_report_file(report_res.raw_output, t)
    return report_res.raw_output, path
