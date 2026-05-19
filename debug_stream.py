"""Live debug stream to a personal Telegram chat during hunts."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from telegram import Bot
from telegram.constants import ParseMode

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)

log = logging.getLogger("dapa.debug")

MAX_LEN = 1000


def _debug_chat_id() -> str:
    return os.getenv("DEBUG_CHAT_ID", "").strip()


def _trim(text: str, limit: int = MAX_LEN) -> str:
    s = str(text or "").strip()
    if len(s) <= limit:
        return s
    return s[:limit] + "…"


def _format_message(stream_type: str, content: str, **kwargs: Any) -> str:
    t = stream_type.lower().strip()

    if t == "thought":
        return f"💭 *Thought:*\n{_trim(content)}"

    if t == "action":
        tool = kwargs.get("tool") or content or "?"
        target = kwargs.get("target") or "?"
        return f"⚡ *Running:* `{tool}` on `{target}`"

    if t == "output":
        return f"📤 *Output:*\n```\n{_trim(content)}\n```"

    if t == "finding":
        return f"🚨 *Finding:*\n{_trim(content)}"

    if t == "done":
        return f"✅ *Hunt complete*\n{_trim(content)}"

    return f"🔧 *{stream_type}:*\n{_trim(content)}"


def is_enabled() -> bool:
    return bool(_debug_chat_id())


async def stream(
    bot: Bot | None,
    stream_type: str,
    content: str = "",
    **kwargs: Any,
) -> None:
    """
    Send a debug message to DEBUG_CHAT_ID. Never raises — failures are logged only.
    """
    debug_id = _debug_chat_id()
    if not bot or not debug_id:
        return

    try:
        chat_id = int(debug_id)
    except ValueError:
        log.warning("Invalid DEBUG_CHAT_ID: %r", debug_id)
        return

    text = _format_message(stream_type, content, **kwargs)
    if kwargs.get("step"):
        text = f"_Step {kwargs['step']}_\n{text}"

    try:
        await bot.send_message(
            chat_id=chat_id,
            text=text[:4096],
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except Exception as exc:
        try:
            await bot.send_message(chat_id=chat_id, text=text[:4096])
        except Exception as exc2:
            log.debug("Debug stream failed (%s): %s", stream_type, exc2 or exc)
