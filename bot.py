"""
DAPA — Autonomous Bug Bounty Telegram Bot
Entry point: python bot.py
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from dotenv import load_dotenv

_AGENT_DIR = Path(__file__).resolve().parent
load_dotenv(_AGENT_DIR / ".env", override=True)

from check_tools import check_and_install, ensure_path
from tool_runner import verified_run

ensure_path()

from telegram import Bot, Update
from telegram.constants import ParseMode
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from path_utils import extract_local_path
from router import RouteResult, detect_intent, extract_github_url, handle_route, parse_slash_command
import monitor

PATH_IN_MESSAGE_RE = re.compile(r"(/mnt/[\w/]+|C:\\[\w\\]+)", re.IGNORECASE)
GITHUB_URL_RE = re.compile(r"https://github\.com/[\w\.\-]+/[\w\.\-]+", re.IGNORECASE)

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("dapa")

def _env(key: str, default: str = "") -> str:
    """Read env var; treat blank as missing (dotenv often sets KEY= with no value)."""
    return (os.getenv(key) or default).strip()


# Main bot (you): hunts, commands, validated findings
# Monitor bot (optional): step-by-step telemetry to MONITOR_CHAT_ID
MAIN_BOT_TOKEN = _env("MAIN_BOT_TOKEN") or _env("TELEGRAM_BOT_TOKEN")
MONITOR_BOT_TOKEN = _env("MONITOR_BOT_TOKEN")

MAX_MSG_LEN = 4000


def _parse_allowed_ids() -> set[int]:
    ids: set[int] = set()
    for key in ("ALLOWED_USER_ID", "DEBUG_CHAT_ID", "MONITOR_CHAT_ID"):
        raw = os.getenv(key, "").strip()
        if raw.isdigit():
            ids.add(int(raw))
    extra = os.getenv("ALLOWED_USER_IDS", "")
    for part in extra.replace(" ", "").split(","):
        if part.isdigit():
            ids.add(int(part))
    return ids


ALLOWED_IDS = _parse_allowed_ids()


def authorised(user_id: int) -> bool:
    if not ALLOWED_IDS:
        return True
    return user_id in ALLOWED_IDS


async def _guard(update: Update) -> bool:
    user = update.effective_user
    if not user or not authorised(user.id):
        if update.message:
            uid = user.id if user else "?"
            if ALLOWED_IDS:
                await update.message.reply_text(
                    f"🚫 Not authorised.\n\n"
                    f"Your Telegram ID: `{uid}`\n"
                    f"Add it to `ALLOWED_USER_ID` in agent/.env and restart.",
                    parse_mode=ParseMode.MARKDOWN,
                )
            else:
                await update.message.reply_text("🚫 Not authorised.")
        return False
    return True


def _chunk_message(text: str, size: int = MAX_MSG_LEN) -> list[str]:
    if len(text) <= size:
        return [text]
    chunks: list[str] = []
    while text:
        chunks.append(text[:size])
        text = text[size:]
    return chunks


async def _send_long(update: Update, text: str, *, parse_mode: str | None = ParseMode.MARKDOWN) -> None:
    for chunk in _chunk_message(text):
        try:
            await update.message.reply_text(chunk, parse_mode=parse_mode)
        except Exception:
            await update.message.reply_text(chunk)


async def _make_sender(update: Update):
    async def send_update(msg: str) -> None:
        if not msg or not update.message:
            return
        try:
            await update.message.reply_text(msg[:MAX_MSG_LEN], parse_mode=ParseMode.MARKDOWN)
        except Exception:
            await update.message.reply_text(msg[:MAX_MSG_LEN])

    return send_update


async def _make_hunt_user_sender(update: Update):
    """Main chat: hunt started, step pings, validated findings only, final report."""

    async def send_user(msg: str) -> None:
        if not msg or not update.message:
            return
        if msg.startswith("✅ *Validated finding"):
            try:
                await update.message.reply_text(msg[:MAX_MSG_LEN], parse_mode=ParseMode.MARKDOWN)
            except Exception:
                await update.message.reply_text(msg[:MAX_MSG_LEN])
            return
        if msg.startswith("⏳") or "Hunt" in msg or "audit" in msg.lower():
            try:
                await update.message.reply_text(msg[:MAX_MSG_LEN], parse_mode=ParseMode.MARKDOWN)
            except Exception:
                await update.message.reply_text(msg[:MAX_MSG_LEN])

    return send_user


async def _process(update: Update, route: RouteResult) -> None:
    user_id = update.effective_user.id
    bot = update.get_bot()

    if route.mode == "hunt" and route.target:
        local = route.local_path or extract_local_path(update.message.text or "")
        if route.hunt_type == "repo":
            extra = "\n📥 Will clone repo, run forge/slither/semgrep or cargo tools, then ReAct analysis."
        else:
            extra = f"\n📂 Local repo: `{local}`" if local else ""
        await update.message.reply_text(
            f"🔍 Hunt started on `{route.target}`…{extra}\n"
            f"_Validated findings only (confidence ≥7/10). Monitor bot has full telemetry._",
            parse_mode=ParseMode.MARKDOWN,
        )
        send_user = await _make_hunt_user_sender(update)
        result = await handle_route(user_id, route, send_user, bot=bot)
        await _send_long(update, result)
        return

    send_update = await _make_sender(update)
    result = await handle_route(user_id, route, send_update, bot=bot)
    await _send_long(update, result)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _guard(update):
        return
    await update.message.reply_text(
        "🎯 *DAPA — Autonomous Bug Bounty Agent*\n\n"
        "*Main bot:* commands + validated findings (≥7/10 confidence)\n"
        "*Monitor bot:* full ReAct telemetry\n\n"
        "`/hunt <address> [path]` — contract audit\n"
        "`audit https://github.com/user/repo` — clone & audit GitHub\n"
        "`/repo <github-url>` — same as above\n"
        "`audit /mnt/c/path/to/repo` — local folder\n"
        "`/web` `/recon` `/scope` `/status` `/history` `/agents` `/stop` `/report`\n"
        "`/clear` — multi-agent coordinator (recon, web, contract, code)\n"
        "`/selftest` — verify real shell access (anti-hallucination)\n\n"
        "Natural language hunts supported.",
        parse_mode=ParseMode.MARKDOWN,
    )


async def _slash(update: Update, context: ContextTypes.DEFAULT_TYPE, command: str) -> None:
    if not await _guard(update):
        return
    route = parse_slash_command(command, context.args or [])
    if route.mode == "usage":
        cmd = route.params.get("cmd", command)
        await update.message.reply_text(f"Usage: `/{cmd} <target>`", parse_mode=ParseMode.MARKDOWN)
        return
    await _process(update, route)


async def cmd_scope(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "scope")


async def cmd_hunt(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "hunt")


async def cmd_web(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "web")


async def cmd_recon(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "recon")


async def cmd_validate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "validate")


async def cmd_poc(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "poc")


async def cmd_report(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await cmd_report_doc(update, context)


async def cmd_triage(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "triage")


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "status")


async def cmd_history(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "history")


async def cmd_agents(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "agents")


async def cmd_stop(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "stop")


async def cmd_report_doc(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _guard(update):
        return
    route = parse_slash_command("report", context.args or [])
    route.params["chat_id"] = update.effective_chat.id
    result = await handle_route(
        update.effective_user.id,
        route,
        await _make_sender(update),
        bot=update.get_bot(),
    )
    await _send_long(update, result)


async def cmd_clear(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "clear")


async def cmd_repo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _slash(update, context, "repo")


async def cmd_selftest(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Verify real shell access — echo, python3, and one bounty tool."""
    if not await _guard(update):
        return

    import shutil

    user_id = update.effective_user.id
    third_tool = "subfinder"
    for candidate in ("subfinder", "nuclei", "slither", "semgrep", "feroxbuster", "git"):
        if shutil.which(candidate):
            third_tool = candidate
            break

    tests = [
        ('echo "DAPA_SHELL_TEST_OK"', "shell echo"),
        ("which python3", "python3"),
        (f"which {third_tool}", third_tool),
    ]

    lines = ["🔬 *DAPA self-test* — real shell verification\n"]
    all_ok = True

    for command, label in tests:
        result = await verified_run(command, user_id=user_id)
        ran = bool(result.get("ran"))
        output = (result.get("output") or "").strip()
        error = (result.get("error") or "").strip()
        ok = ran and bool(output)
        if not ok:
            all_ok = False

        icon = "✅" if ok else "❌"
        body = output if output else error or "(empty)"
        lines.append(
            f"{icon} *{label}*\n"
            f"Command: `{command}`\n"
            f"ran={ran} | exit={result.get('exit_code', '?')}\n"
            f"```\n{body[:800]}\n```\n"
        )

    if all_ok:
        lines.append(
            "✅ All three steps returned real output.\n"
            "Shell access is verified — hallucination guards are active."
        )
    else:
        lines.append(
            "❌ One or more steps returned empty output.\n"
            "Install missing tools (`python bot.py` runs check_tools) before hunting."
        )

    await _send_long(update, "\n".join(lines))


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _guard(update):
        return
    text = update.message.text or ""
    route = detect_intent(text)

    github_match = GITHUB_URL_RE.search(text)
    if github_match and route.hunt_type != "repo":
        url = extract_github_url(text) or github_match.group(0)
        if url and (
            "audit" in text.lower()
            or re.search(r"\b(hunt|scan|check|bug)\b", text, re.I)
        ):
            route = RouteResult("hunt", target=url, hunt_type="repo")

    if route.mode == "hunt":
        await _process(update, route)
    else:
        await update.message.reply_text("💬 …")
        result = await handle_route(
            update.effective_user.id,
            route,
            await _make_sender(update),
            bot=update.get_bot(),
        )
        await _send_long(update, result)


async def _post_init(_application: Application) -> None:
    """Run inside the bot's event loop (do not use asyncio.run before polling)."""
    import db

    try:
        await db.init_db()
    except Exception as exc:
        log.warning("DB init: %s", exc)


async def _post_shutdown(_application: Application) -> None:
    import db

    try:
        await db.close_db()
    except Exception:
        pass


def _build_main_app() -> Application:
    app = (
        Application.builder()
        .token(MAIN_BOT_TOKEN)
        .post_init(_post_init)
        .post_shutdown(_post_shutdown)
        .build()
    )
    commands = {
        "start": cmd_start,
        "scope": cmd_scope,
        "hunt": cmd_hunt,
        "repo": cmd_repo,
        "web": cmd_web,
        "recon": cmd_recon,
        "validate": cmd_validate,
        "poc": cmd_poc,
        "report": cmd_report,
        "triage": cmd_triage,
        "status": cmd_status,
        "history": cmd_history,
        "agents": cmd_agents,
        "stop": cmd_stop,
        "clear": cmd_clear,
        "selftest": cmd_selftest,
    }
    for name, handler in commands.items():
        app.add_handler(CommandHandler(name, handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
    return app


def main() -> None:
    if not MAIN_BOT_TOKEN:
        raise ValueError(
            "No main bot token in agent/.env — set TELEGRAM_BOT_TOKEN=... "
            "(or MAIN_BOT_TOKEN). Get it from @BotFather on Telegram."
        )

    log.info("Checking bounty tools...")
    try:
        check_and_install()
    except Exception as exc:
        log.warning("Tool check failed: %s", exc)

    if MONITOR_BOT_TOKEN:
        monitor_app = Application.builder().token(MONITOR_BOT_TOKEN).build()
        monitor.init(monitor_app.bot)
        log.info("Monitor bot initialized → chat %s", os.getenv("MONITOR_CHAT_ID", "?"))
    else:
        monitor.init(None)
        log.warning("MONITOR_BOT_TOKEN not set — monitor feed disabled")

    main_app = _build_main_app()
    log.info("Main bot polling — allowed IDs: %s", sorted(ALLOWED_IDS) or "all")
    main_app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
