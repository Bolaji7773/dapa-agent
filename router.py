"""Intent detection and message routing for DAPA."""

from __future__ import annotations

import os
import re
from typing import Any

from agents.coordinator import generate_report_file, run_coordinated_hunt
from hunt_control import get_active_agents, stop_hunt
import db
from ai_client import ask_simple, chat
from path_utils import extract_local_path
from session import (
    append_history,
    clear_user_session,
    format_status,
    get_user_session,
    start_hunt,
    update_user_session,
)
from skill_loader import load_skill

DOMAIN_RE = re.compile(
    r"(?:https?://)?(?:www\.)?"
    r"([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)",
    re.IGNORECASE,
)
CONTRACT_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

HUNT_KEYWORDS = re.compile(
    r"\b(hunt|scan|recon|reconnaissance|enumerate|enum|check|audit|pentest|"
    r"bug\s*bounty|find\s+bugs|vulnerability|vulnerabilities|fuzz|brute|"
    r"exploit|attack\s+surface|nuclei|subdomain)\b",
    re.IGNORECASE,
)
WEB_KEYWORDS = re.compile(
    r"\b(web|website|app|api|endpoint|xss|sqli|idor|ssrf)\b",
    re.IGNORECASE,
)
CONTRACT_KEYWORDS = re.compile(
    r"\b(contract|solidity|slither|smart\s*contract|defi|token|proxy|forge)\b",
    re.IGNORECASE,
)
GITHUB_RE = re.compile(
    r"https://github\.com/[\w\.\-]+/[\w\.\-]+(?:\.git)?/?",
    re.IGNORECASE,
)


class RouteResult:
    def __init__(
        self,
        mode: str,
        *,
        target: str | None = None,
        hunt_type: str | None = None,
        text: str | None = None,
        params: dict[str, Any] | None = None,
        local_path: str | None = None,
        contract_address: str | None = None,
        github_url: str | None = None,
    ):
        self.mode = mode
        self.target = target
        self.hunt_type = hunt_type
        self.text = text
        self.params = params or {}
        self.local_path = local_path
        self.contract_address = contract_address
        self.github_url = github_url


def detect_intent(message: str) -> RouteResult:
    """Classify a free-text message as chat or hunt."""
    text = (message or "").strip()
    if not text:
        return RouteResult("chat", text=text)

    github_url = extract_github_url(text)
    local_path = extract_local_path(text)

    # GitHub in chat → clone remotely (do not require a local folder)
    if github_url:
        contract = _extract_contract(text)
        wants_hunt = bool(
            HUNT_KEYWORDS.search(text)
            or text.lower().startswith(("audit", "scan", "check", "clone", "hunt"))
            or CONTRACT_KEYWORDS.search(text)
            or len(text.strip()) < 120
        )
        if wants_hunt:
            hunt_type = "contract" if (contract or CONTRACT_KEYWORDS.search(text)) else "repo"
            return RouteResult(
                "hunt",
                target=contract or github_url,
                hunt_type=hunt_type,
                contract_address=contract,
                github_url=github_url,
            )

    local_path = local_path or None
    contract = _extract_contract(text)
    url = _extract_url(text)
    domain = _extract_domain(text)

    # Local folder audit: "audit /mnt/c/..." or "hunt 0x... /mnt/c/..."
    if local_path:
        is_audit = bool(
            HUNT_KEYWORDS.search(text)
            or CONTRACT_KEYWORDS.search(text)
            or contract
            or text.lower().startswith("audit")
        )
        if is_audit:
            target = contract or local_path
            return RouteResult(
                "hunt",
                target=target,
                local_path=local_path,
                contract_address=contract,
                hunt_type="contract",
            )

    if contract and (HUNT_KEYWORDS.search(text) or CONTRACT_KEYWORDS.search(text) or not domain):
        return RouteResult(
            "hunt",
            target=contract,
            contract_address=contract,
            hunt_type="contract",
        )

    if domain and HUNT_KEYWORDS.search(text):
        hunt_type = "web" if WEB_KEYWORDS.search(text) else "recon"
        if CONTRACT_KEYWORDS.search(text):
            hunt_type = "contract"
        return RouteResult("hunt", target=domain, hunt_type=hunt_type)

    if url and HUNT_KEYWORDS.search(text):
        return RouteResult("hunt", target=url, hunt_type="web")

    if domain and not HUNT_KEYWORDS.search(text):
        return RouteResult("chat", text=text)

    return RouteResult("chat", text=text)


def parse_slash_command(command: str, args: list[str]) -> RouteResult:
    """Map Telegram slash commands to routing modes."""
    cmd = command.lstrip("/").lower()
    arg_text = " ".join(args).strip()

    if cmd == "clear":
        return RouteResult("clear")
    if cmd == "status":
        return RouteResult("status")
    if cmd == "history":
        return RouteResult("history")
    if cmd == "agents":
        return RouteResult("agents")
    if cmd == "stop":
        return RouteResult("stop")
    if cmd == "report":
        return RouteResult("report_file", params={"target": arg_text or None})
    if cmd == "triage":
        return RouteResult("triage")
    if cmd == "scope":
        return RouteResult("scope", params={"url": arg_text})
    if cmd == "validate":
        return RouteResult("validate", params={"finding": arg_text})
    if cmd == "poc":
        return RouteResult("poc", params={"finding": arg_text})
    if cmd == "repo":
        if not arg_text:
            return RouteResult("usage", params={"cmd": cmd})
        url = extract_github_url(arg_text) or arg_text.strip()
        return RouteResult("hunt", target=url, hunt_type="repo", github_url=url)

    hunt_commands = {"hunt": "contract", "web": "web", "recon": "recon"}
    if cmd in hunt_commands:
        if not arg_text:
            return RouteResult("usage", params={"cmd": cmd})
        gh = extract_github_url(arg_text)
        if gh:
            contract = _extract_contract(arg_text)
            return RouteResult(
                "hunt",
                target=contract or gh,
                hunt_type="contract" if contract else "repo",
                contract_address=contract,
                github_url=gh,
            )
        local_path = extract_local_path(arg_text)
        contract = _extract_contract(arg_text)
        target = contract or local_path or arg_text.split()[0]
        return RouteResult(
            "hunt",
            target=target,
            local_path=local_path,
            contract_address=contract,
            hunt_type=hunt_commands[cmd],
        )

    return RouteResult("chat", text=arg_text or command)


async def handle_route(
    user_id: int,
    route: RouteResult,
    send_update=None,
    bot=None,
) -> str:
    if route.mode == "clear":
        clear_user_session(user_id)
        return "✅ Session cleared."

    if route.mode == "status":
        return await _run_status(user_id)

    if route.mode == "history":
        return await _run_history(user_id)

    if route.mode == "agents":
        return await _run_agents(user_id)

    if route.mode == "stop":
        stopped = await stop_hunt(user_id)
        return "🛑 Hunt stopped." if stopped else "No active hunt to stop."

    if route.mode == "report_file":
        chat_id = route.params.get("chat_id")
        return await _run_report_file(
            user_id,
            route.params.get("target"),
            bot=bot,
            chat_id=chat_id,
        )

    if route.mode == "usage":
        cmd = route.params.get("cmd", "command")
        return f"Usage: `/{cmd} <target>`"

    if route.mode == "hunt" and route.target:
        start_hunt(
            user_id,
            route.target,
            route.hunt_type or "recon",
            local_path=route.local_path,
            contract_address=route.contract_address,
        )
        gh = route.github_url or (
            route.target if route.hunt_type == "repo" else None
        )
        return await run_coordinated_hunt(
            user_id,
            route.target,
            route.hunt_type or "recon",
            send_user=send_update,
            bot=bot,
            local_path=route.local_path,
            contract_address=route.contract_address,
            github_url=gh,
        )

    if route.mode == "scope":
        return await _run_scope(user_id, route.params.get("url", ""))

    if route.mode == "validate":
        return await _run_skill_task(user_id, "validate", route.params.get("finding", ""))

    if route.mode == "poc":
        return await _run_skill_task(user_id, "poc", route.params.get("finding", ""))

    if route.mode == "report":
        return await _run_skill_task(user_id, "report", route.params.get("finding", ""))

    if route.mode == "triage":
        return await _run_triage(user_id)

    if route.mode == "chat":
        return await _run_chat(user_id, route.text or "")

    return "❓ I didn't understand that. Try `/start` for commands."


async def _run_chat(user_id: int, text: str) -> str:
    session = get_user_session(user_id)
    skill = load_skill("chat")
    context = (
        f"Session: target={session.get('target')}, "
        f"local_path={session.get('local_path')}, "
        f"findings={len(session.get('findings', []))}, "
        f"hunting={session.get('hunting')}"
    )
    messages = list(session.get("history", []))
    if not messages:
        messages.append({
            "role": "user",
            "content": f"{skill}\n\n{context}\n\nUser: {text}",
        })
    else:
        messages.append({"role": "user", "content": text})

    result, err, _ = await chat(user_id, messages[-12:], hunting=False)
    if err:
        return err
    append_history(user_id, "user", text)
    append_history(user_id, "assistant", result or "")
    return result or "❌ Empty response."


async def _run_scope(user_id: int, url: str) -> str:
    if not url:
        return "Usage: `/scope <immunefi-or-hackerone-url>`"

    import asyncio
    import sys

    scrape_path = os.path.join(os.path.dirname(__file__), "tools", "python", "platform_scrape.py")
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        scrape_path,
        url,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
    raw = stdout.decode("utf-8", errors="replace").strip()
    if not raw:
        raw = stderr.decode("utf-8", errors="replace").strip() or "[SCOPE] Scraper returned no output."

    skill = load_skill("scope")
    prompt = (
        f"{skill}\n\nScrape result:\n{raw[:3000]}\n\n"
        "Extract: program name, in-scope assets, out-of-scope, reward tiers. Markdown output."
    )
    result = await ask_simple(user_id, prompt)
    update_user_session(user_id, scope_url=url, scope_data=result)
    return f"📋 *Scope loaded*\n\n{result}"


async def _run_skill_task(user_id: int, skill_name: str, finding: str) -> str:
    if not finding:
        return f"Usage: `/{skill_name} <finding description>`"
    session = get_user_session(user_id)
    skill = load_skill(skill_name)
    prompt = (
        f"{skill}\n\n"
        f"FINDING: {finding}\n"
        f"TARGET: {session.get('target') or 'unknown'}\n"
        f"LOCAL PATH: {session.get('local_path') or 'none'}\n"
        f"SCOPE:\n{(session.get('scope_data') or 'No scope loaded.')[:2000]}"
    )
    return await ask_simple(user_id, prompt)


async def _run_status(user_id: int) -> str:
    db_stats = await db.get_session_stats(user_id)
    session = get_user_session(user_id)
    agents = await get_active_agents(user_id)
    lines = [
        format_status(user_id),
        "",
        "*Database session:*",
        f"Target: `{db_stats.get('target', 'none')}`",
        f"Status: {db_stats.get('status', 'idle')}",
        f"Validated: {db_stats.get('validated', 0)} | Discarded: {db_stats.get('discarded', 0)}",
        f"Active agents: {', '.join(agents) if agents else 'none'}",
        f"Hunting: {session.get('hunting', False)}",
    ]
    return "\n".join(lines)


async def _run_history(user_id: int) -> str:
    rows = await db.get_history(user_id, limit=10)
    if not rows:
        return "No findings in database yet."
    parts = ["📜 *Last 10 findings*\n"]
    for r in rows:
        parts.append(
            f"• [{r.get('severity', '?')}] {r.get('title', '?')[:60]} "
            f"(conf {r.get('confidence', '?')}/10)"
        )
    return "\n".join(parts)


async def _run_agents(user_id: int) -> str:
    agents = await get_active_agents(user_id)
    if not agents:
        return "No specialist agents running."
    return "⚡ *Active agents:*\n" + "\n".join(f"• `{a}`" for a in agents)


async def _run_report_file(
    user_id: int,
    target: str | None,
    bot=None,
    chat_id: int | None = None,
) -> str:
    text, path = await generate_report_file(user_id, target)
    if bot and chat_id and path.exists():
        try:
            with open(path, "rb") as doc:
                await bot.send_document(
                    chat_id=chat_id,
                    document=doc,
                    filename=path.name,
                    caption=f"DAPA report — {target or 'session'}",
                )
            return "📄 Full report sent as document."
        except Exception as exc:
            return f"Report generated at `{path}` but send failed: {exc}\n\n{text[:2000]}"
    return f"📄 Report saved to `{path}`\n\n{text[:2000]}"


async def _run_triage(user_id: int) -> str:
    session = get_user_session(user_id)
    findings = session.get("findings", [])
    if not findings:
        return "❌ No findings yet. Start a hunt with `/web example.com` or mention a target."
    summary = "\n\n---\n\n".join(
        f"Target: {f.get('target', '?')}\n{(f.get('report') or f.get('analysis', ''))[:800]}"
        for f in findings
    )
    skill = load_skill("triage")
    return await ask_simple(user_id, f"{skill}\n\nSession findings:\n{summary}")


def extract_github_url(text: str) -> str | None:
    m = GITHUB_RE.search(text or "")
    if m:
        return m.group(0).rstrip("/")
    return None


def _extract_contract(text: str) -> str | None:
    m = CONTRACT_RE.search(text)
    return m.group(1) if m else None


def _extract_url(text: str) -> str | None:
    m = URL_RE.search(text)
    return m.group(0) if m else None


def _extract_domain(text: str) -> str | None:
    for m in DOMAIN_RE.finditer(text):
        candidate = m.group(1) or m.group(0)
        candidate = candidate.lower().strip().rstrip(".,;)")
        if candidate and "." in candidate and not candidate.endswith((".md", ".py", ".json")):
            return candidate
    return None
