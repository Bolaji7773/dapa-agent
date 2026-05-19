"""ReAct agent loop: THINK → ACT → OBSERVE → REPEAT until done."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from typing import Awaitable, Callable

from ai_client import chat, parse_hunt_json
from contract_hunt import contract_source_pipeline, local_folder_audit
from repo_audit import DAPA_REPO_DIR, audit_cloned_repo
from repo_manager import ensure_repo_for_hunt, release_repo_clone
from debug_stream import stream as debug_stream
import monitor
from path_utils import slither_path
from session import (
    add_finding,
    add_validated_finding,
    append_history,
    get_user_session,
    mark_tool_used,
    update_user_session,
)
from skill_loader import load_skill
from tool_runner import (
    AVAILABLE_TOOLS,
    DAPA_REPO_CLONE_DIR,
    _build_command,
    is_tool_output_unusable,
    read_repo_sol_sources,
    verified_run,
    verified_run_tool,
)
import validator

log = logging.getLogger(__name__)

MAX_STEPS = int(os.getenv("AGENT_MAX_STEPS", "20"))

SendFn = Callable[[str], Awaitable[None]]

_FINDING_RE = re.compile(
    r"\b(CRITICAL|HIGH|MEDIUM)\b|"
    r"\[(critical|high)\]|"
    r"\b(IDOR|RCE|SQLi|SSRF|reentrancy|overflow)\b|"
    r"vulnerability\s+found|confirmed\s+finding|"
    r"FAIL|failing tests",
    re.IGNORECASE,
)


async def run_with_repo(
    user_id: int,
    github_url: str,
    send_user: SendFn | None = None,
    bot=None,
) -> str:
    """Clone GitHub repo from chat, run stack tools, ReAct analysis, then clean up."""
    try:
        repo_path, clone_msg = await ensure_repo_for_hunt(user_id, github_url)
        if send_user:
            await send_user(clone_msg)
        await debug_stream(bot, "output", clone_msg, step="clone")
        if not repo_path:
            return f"❌ Clone failed:\n{clone_msg}"

        if send_user:
            await send_user("🔧 Running automated audit tools on cloned repo…")

        prefetch = await audit_cloned_repo(repo_path, user_id=user_id)
        await debug_stream(bot, "output", prefetch[:4000], step="repo-audit")

        return await run_hunt(
            user_id,
            github_url,
            "contract",
            send_user=send_user,
            bot=bot,
            local_path=repo_path,
            skip_local_audit=True,
            repo_prefetch=prefetch,
        )
    finally:
        cleanup_msg = release_repo_clone(user_id)
        await debug_stream(bot, "thought", cleanup_msg, step="cleanup")


async def run_hunt(
    user_id: int,
    target: str,
    hunt_type: str,
    send_user: SendFn | None = None,
    bot=None,
    *,
    local_path: str | None = None,
    contract_address: str | None = None,
    skip_local_audit: bool = False,
    repo_prefetch: str | None = None,
) -> str:
    skill_context = _build_skill_context(hunt_type, target)
    session = get_user_session(user_id)

    if local_path and os.path.isdir(local_path):
        local_path = os.path.normpath(local_path)
        corpus, _paths = read_repo_sol_sources(local_path)
        if corpus:
            update_user_session(
                user_id,
                repo_source_corpus=corpus,
                repo_clone_path=local_path,
            )

    addr = contract_address or (target if str(target).startswith("0x") else None)

    update_user_session(
        user_id,
        target=target,
        hunt_type=hunt_type,
        hunting=True,
        tools_used=[],
        local_path=local_path,
        contract_address=addr,
        validated_findings=[],
        last_real_tool_output=False,
    )

    await monitor.hunt_started(target, hunt_type, local_path)
    await debug_stream(
        bot,
        "thought",
        f"Hunt started | type={hunt_type} | target={target} | local={local_path or 'none'}",
    )

    prefetch_parts: list[str] = []

    if repo_prefetch:
        prefetch_parts.append(repo_prefetch)
    elif local_path and not skip_local_audit:
        if send_user:
            await send_user(f"📂 Running local audit on `{local_path}`…")
        await debug_stream(bot, "action", "", tool="local_audit", target=local_path)
        local_report = await local_folder_audit(local_path, user_id=user_id)
        prefetch_parts.append(local_report)
        await debug_stream(bot, "output", local_report, step="local")
        if local_report and len(local_report.strip()) > 80 and not _is_prefetch_only_errors(local_report):
            update_user_session(user_id, last_real_tool_output=True)
            for hit in _extract_findings_from_output(local_report):
                await _process_potential_finding(
                    hit, user_id, addr, bot, step="local", send_user=None, from_tool=True,
                )

    if hunt_type in ("contract", "hunt") and addr and not local_path:
        if send_user:
            await send_user(f"🔎 Fetching contract source for `{addr}` (5-step fallback)…")
        chain_report = await contract_source_pipeline(addr, user_id=user_id)
        prefetch_parts.append(chain_report)
        await debug_stream(bot, "output", chain_report, step="prefetch")
    elif hunt_type in ("contract", "hunt") and addr and local_path:
        chain_report = await contract_source_pipeline(addr, user_id=user_id)
        prefetch_parts.append(chain_report)
        await debug_stream(bot, "output", chain_report, step="etherscan")

    prefetch = "\n\n".join(prefetch_parts)
    if prefetch and len(prefetch.strip()) > 80 and not _is_prefetch_only_errors(prefetch):
        update_user_session(user_id, last_real_tool_output=True)
        for hit in _extract_findings_from_output(prefetch):
            await _process_potential_finding(
                hit, user_id, addr, bot, step="prefetch", from_tool=True,
            )

    path_hint = _path_instructions(user_id, local_path)

    forge_note = ""
    if prefetch and "forge build" in prefetch.lower():
        failed = any(
            x in prefetch.lower()
            for x in ("failed", "error", "compiler run", "exit 1", "[error]")
        )
        if failed:
            forge_note = (
                "\nFORGE BUILD NOTE: compile failed but hunt continues — "
                "slither --no-compile and semgrep (p/defi, p/smart-contracts) "
                "were or will be run. Do not stop; analyze available tool output.\n"
            )

    bootstrap = (
        f"TARGET: {target}\n"
        f"CONTRACT: {addr or 'n/a'}\n"
        f"LOCAL PATH: {local_path or 'none'}\n"
        f"HUNT TYPE: {hunt_type}\n"
        f"SCOPE CONTEXT:\n{session.get('scope_data') or 'No scope loaded.'}\n\n"
        f"{path_hint}\n"
        f"{forge_note}\n"
        f"PREFETCH RESULTS:\n{prefetch or 'No prefetch yet.'}\n\n"
        f"All findings are validated internally (confidence ≥7/10) before the user sees them. "
        f"Focus on HIGH/CRITICAL exploit classes only.\n\n"
        f"ANTI-HALLUCINATION: Only cite data from PREFETCH or 'Real tool output:' blocks. "
        f"Your next step MUST include a real bash command in the JSON 'command' field."
    )
    append_history(user_id, "user", bootstrap)

    commands_used: set[str] = set()

    for step in range(1, MAX_STEPS + 1):
        if send_user and step % 3 == 0:
            label = local_path or target
            await send_user(f"⏳ Step {step}/{MAX_STEPS} — still working on `{label}`…")

        session = get_user_session(user_id)
        messages = list(session.get("history", []))

        # 1. THINK — AI decides next bash command
        raw, err, usage = await chat(
            user_id, messages, hunting=True, skill_context=skill_context,
        )
        tokens = usage.get("total_tokens") or (
            (usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0)
        )
        await monitor.ai_call(tokens if tokens else None)

        if err:
            if send_user:
                await send_user(err)
            await debug_stream(bot, "done", f"Hunt aborted: {err}")
            await monitor.hunt_done(f"Aborted: {err}")
            update_user_session(user_id, hunting=False)
            return err

        step_data = parse_hunt_json(raw or "")
        if not step_data:
            await debug_stream(bot, "error", f"Invalid JSON: {(raw or '')[:200]}", step=step)
            append_history(
                user_id,
                "user",
                "Invalid JSON. Reply ONLY with the hunt JSON schema including 'command'.",
            )
            continue

        thought = step_data.get("thought", "")
        action = str(step_data.get("action", "")).lower().strip()
        message = step_data.get("message", "")
        done = bool(step_data.get("done", False))
        command = str(step_data.get("command", "") or "").strip()
        args = step_data.get("args") or {}

        if thought:
            await debug_stream(bot, "thought", thought, step=step)
            await monitor.step_thought(step, thought)

        if message and send_user:
            try:
                await send_user(message[:500])
            except Exception:
                pass

        # 2. DONE — only if real tool output exists (otherwise hard stop)
        if done or action == "done":
            if not get_user_session(user_id).get("last_real_tool_output"):
                return await _hard_stop_no_tool_output(user_id, send_user, bot, step)

            raw_report = _clean_user_report(message or thought or "Hunt complete.")
            final_message, _ = await validator.validate_report(
                raw_report, addr, user_id=user_id,
            )
            if not final_message.strip() or "No findings met" in final_message:
                if prefetch and _has_real_findings(prefetch):
                    final_message, _ = await validator.validate_report(
                        prefetch, addr, user_id=user_id,
                    )

            await debug_stream(bot, "done", final_message, step=step)
            await monitor.hunt_done(final_message[:300])
            update_user_session(user_id, hunting=False)
            add_finding(user_id, {
                "target": target,
                "type": hunt_type,
                "local_path": local_path,
                "report": final_message,
            })
            return final_message

        # Named tool (e.g. clone_repo) without shell command string
        if not command and action == "clone_repo":
            url = args.get("url") or args.get("target") or target
            clone_cmd = f"clone_repo {url}"
            result = await verified_run_tool("clone_repo", {"url": url}, user_id=user_id)
            await monitor.tool_output("clone_repo", result)
            if _must_hard_stop(result):
                return await _hard_stop_tool_failure(
                    user_id, clone_cmd, result, send_user, bot, step,
                )
            output = (result.get("output") or "").strip()
            update_user_session(user_id, last_real_tool_output=True, local_path=DAPA_REPO_CLONE_DIR)
            append_history(user_id, "assistant", raw or "")
            append_history(user_id, "user", f"Real tool output:\n{output[:3000]}")
            await asyncio.sleep(1)
            continue

        # Back-compat: build command from action+args if AI omitted command
        if not command and action and action != "done":
            _apply_session_paths(user_id, action, args, target, local_path)
            if action in AVAILABLE_TOOLS:
                command = (_build_command(action, args) or "").strip()

        if not command:
            await debug_stream(bot, "error", "AI gave no command", step=step)
            append_history(
                user_id,
                "user",
                "[OBSERVE] No command field. Provide exact bash in 'command' and set done:false.",
            )
            continue

        if command in commands_used or mark_tool_used(user_id, command):
            append_history(
                user_id,
                "user",
                f"Already ran: `{command[:120]}`. Pick a different command.",
            )
            continue

        commands_used.add(command)

        # 3. ACT — execute on real shell
        await debug_stream(bot, "action", f"Running: {command}", tool=action or "shell", step=step)
        t0 = await monitor.step_action(step, action or "shell", command[:80])
        await monitor.tool_running(command)

        if action == "clone_repo":
            result = await verified_run_tool(
                "clone_repo",
                {"url": args.get("url") or target},
                user_id=user_id,
            )
        else:
            result = await verified_run(command, user_id=user_id)

        await monitor.tool_output(action or "shell", result)
        await monitor.tool_finished(step, action or "shell", t0)

        if _must_hard_stop(result):
            return await _hard_stop_tool_failure(
                user_id, command, result, send_user, bot, step,
            )

        output = (result.get("output") or "").strip()
        update_user_session(user_id, last_real_tool_output=True)

        if DAPA_REPO_CLONE_DIR in command or "git clone" in command:
            corpus, _ = read_repo_sol_sources(DAPA_REPO_CLONE_DIR)
            if corpus:
                update_user_session(
                    user_id,
                    repo_source_corpus=corpus,
                    repo_clone_path=DAPA_REPO_CLONE_DIR,
                    local_path=DAPA_REPO_CLONE_DIR,
                )

        await debug_stream(bot, "output", output[:500], step=step)
        for hit in _extract_findings_from_output(output):
            await _process_potential_finding(
                hit, user_id, addr, bot, step=step, from_tool=True,
            )

        # 4. OBSERVE — feed only real output back to AI (never fill gaps)
        append_history(user_id, "assistant", raw or "")
        append_history(
            user_id,
            "user",
            f"Real tool output:\n{output[:3000]}",
        )

        await asyncio.sleep(1)

    update_user_session(user_id, hunting=False)
    timeout_raw = f"⏱️ Hunt reached max steps ({MAX_STEPS})."
    if prefetch and _has_real_findings(prefetch):
        timeout_msg, _ = await validator.validate_report(prefetch, addr, user_id=user_id)
    else:
        timeout_msg = (
            f"{timeout_raw}\n\nNo findings met validation threshold. "
            "Check monitor/debug feeds for discarded items."
        )
    await debug_stream(bot, "done", timeout_msg)
    await monitor.hunt_done(timeout_msg[:300])
    if send_user:
        await send_user(timeout_msg)
    return timeout_msg


async def _process_potential_finding(
    raw_finding: str,
    user_id: int,
    contract_address: str | None,
    debug_bot,
    *,
    step: int | str | None = None,
    send_user: SendFn | None = None,
    from_tool: bool = False,
) -> None:
    """Validate before any finding is surfaced to the user."""
    if not from_tool and not get_user_session(user_id).get("last_real_tool_output"):
        await monitor.hallucination_blocked(
            "ai thought/message",
            (raw_finding or "")[:120],
        )
        await debug_stream(
            debug_bot,
            "thought",
            "[BLOCKED] Finding rejected — no verified tool output preceded it.",
            step=step,
        )
        return

    validated = await validator.check(raw_finding, contract_address, user_id=user_id)

    if validated.discarded or validated.confidence < validator.CONFIDENCE_THRESHOLD:
        await debug_stream(
            debug_bot,
            "thought",
            f"[DISCARDED] {validated.title} — confidence {validated.confidence}/10"
            + (f" ({validated.discard_reason})" if validated.discard_reason else ""),
            step=step,
        )
        await monitor.discarded(
            validated.title,
            validated.confidence,
            validated.discard_reason,
        )
        return

    await monitor.validated_queued(validated.title, validated.confidence)
    await debug_stream(debug_bot, "finding", validated.to_report_block(), step=step)

    add_validated_finding(user_id, {
        "title": validated.title,
        "confidence": validated.confidence,
        "description": validated.description[:2000],
    })

    if send_user:
        await send_user(
            f"✅ *Validated finding* ({validated.confidence}/10)\n{validated.title}"
        )


def _path_instructions(user_id: int, local_path: str | None) -> str:
    session = get_user_session(user_id)
    lp = local_path or session.get("local_path")
    if not lp:
        return (
            "SHELL: use full bash commands. Example:\n"
            "  subfinder -d example.com -silent\n"
            "  semgrep --config p/defi /tmp/bounty-target/src --quiet"
        )
    slither_p = slither_path(lp)
    return (
        f"LOCAL REPO: {lp}\n"
        f"Use cd in commands, e.g.:\n"
        f"  cd {lp} && forge build\n"
        f"  slither {slither_p}\n"
        f"  semgrep --config p/defi --config p/smart-contracts {slither_p} --quiet"
    )


def _apply_session_paths(
    user_id: int,
    action: str,
    args: dict,
    target: str,
    local_path: str | None,
) -> None:
    session = get_user_session(user_id)
    lp = local_path or session.get("local_path")
    if not lp:
        if not args.get("target") and not args.get("path"):
            if action in ("semgrep", "slither", "forge_test"):
                args["path"] = "/tmp/bounty-target/"
            else:
                args["target"] = target
        return

    if action == "slither":
        args["path"] = args.get("path") or slither_path(lp)
    elif action in ("semgrep", "forge_test"):
        args["path"] = args.get("path") or lp
    elif action == "mythril":
        args["target"] = args.get("target") or session.get("contract_address") or target
    elif not args.get("target"):
        args["target"] = target


def _tool_target(action: str, args: dict, default: str) -> str:
    return str(args.get("target") or args.get("path") or args.get("local_path") or default)


def _clean_user_report(text: str) -> str:
    return str(text or "").strip() or "Hunt complete."


def _looks_like_finding(text: str) -> bool:
    if not text or len(text) < 20:
        return False
    return bool(_FINDING_RE.search(text))


def _has_real_findings(text: str) -> bool:
    lower = text.lower()
    if any(x in lower for x in ("[critical]", "[high]", "[medium]", "severity:", "fail", "vulnerability")):
        return True
    return "slither" in lower and "finding" in lower


def _extract_findings_from_output(output: str) -> list[str]:
    hits: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        lower = line.lower()
        if any(
            tag in lower
            for tag in ("[critical]", "[high]", "[medium]", "severity:", "finding", "fail", "error")
        ):
            hits.append(line[:500])
        if len(hits) >= 8:
            break
    return hits


def _skill_for_type(hunt_type: str) -> str:
    return {
        "web": "web",
        "recon": "recon",
        "contract": "contract",
        "hunt": "contract",
        "repo": "contract",
    }.get(hunt_type, "recon")


def _build_skill_context(hunt_type: str, target: str) -> str:
    """Load hunt + target-specific skill into system prompt before first AI call."""
    primary = _skill_for_type(hunt_type)
    parts = [
        load_skill("hunt"),
        load_skill(primary),
    ]
    if hunt_type == "web" and primary != "recon":
        parts.append(load_skill("recon"))
    if hunt_type == "repo":
        parts.append(load_skill("contract"))
    if hunt_type in ("contract", "hunt", "repo"):
        try:
            from skills.pashov_loader import load_pashov_skills

            pashov = load_pashov_skills()
            if pashov:
                parts.append(f"# Pashov Audit Group methodology\n{pashov[:4000]}")
        except Exception:
            pass
        try:
            from skills.smart_contract_skills import build_skills_context_block

            parts.append(build_skills_context_block())
        except Exception:
            pass
    header = (
        f"ACTIVE SKILL PACK: hunt + {primary} (target type: {hunt_type})\n"
        f"Follow this methodology for: {target}\n"
    )
    return header + "\n\n---\n\n".join(parts)


def _must_hard_stop(result: dict) -> bool:
    """True when tool output must never reach the AI."""
    if not result.get("ran"):
        return True
    if not (result.get("output") or "").strip():
        return True
    unusable, _ = is_tool_output_unusable(result.get("output"), result)
    return unusable


async def _hard_stop_tool_failure(
    user_id: int,
    command: str,
    result: dict,
    send_user: SendFn | None,
    bot,
    step: int | str,
) -> str:
    """ABSOLUTE STOP — never pass empty/fake output to AI; end hunt immediately."""
    err = (result.get("error") or "no output").strip()

    await debug_stream(
        bot, "error", f"BLOCKED: {command} produced no output", step=step,
    )
    await monitor.hallucination_blocked("tool_execution", command[:120])

    user_msg = (
        f"❌ Tool failed: {command}\n"
        f"Error: {err}\n"
        f"Hunt stopped. Fix the tool first."
    )
    if send_user:
        try:
            await send_user(user_msg)
        except Exception:
            pass

    update_user_session(user_id, hunting=False, last_real_tool_output=False)
    await monitor.hunt_done(f"BLOCKED: {command}"[:300])
    return user_msg


async def _hard_stop_no_tool_output(
    user_id: int,
    send_user: SendFn | None,
    bot,
    step: int | str,
) -> str:
    """HARD STOP when AI tries to finish without any verified tool output."""
    blocked = "BLOCKED: I have no real data to work with."
    await monitor.hallucination_blocked("final report", "done without shell output")
    await debug_stream(bot, "error", blocked, step=step)
    if send_user:
        try:
            await send_user(f"{blocked} Hunt stopped.")
        except Exception:
            pass
    update_user_session(user_id, hunting=False)
    await monitor.hunt_done(blocked)
    return blocked


def _is_prefetch_only_errors(prefetch: str) -> bool:
    """True if prefetch is only errors/skips with no analyzable tool data."""
    lower = prefetch.lower()
    if len(prefetch.strip()) < 80:
        return True
    has_data = any(
        x in lower
        for x in ("finding", "detector", "impact:", "severity", "passed", "failing tests")
    )
    if has_data:
        return False
    return lower.count("[error]") + lower.count("[skip]") > 2
