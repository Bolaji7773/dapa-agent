"""
Monitor bot — live ops feed (ReAct steps, tool timing, AI tokens, validation stats).
Sends to MONITOR_CHAT_ID via MONITOR_BOT_TOKEN. Never raises.
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from telegram import Bot
from telegram.constants import ParseMode

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)

log = logging.getLogger("dapa.monitor")

MONITOR_BOT_TOKEN = os.getenv("MONITOR_BOT_TOKEN", "").strip()
MONITOR_CHAT_ID = os.getenv("MONITOR_CHAT_ID", os.getenv("DEBUG_CHAT_ID", "")).strip()

_bot: Bot | None = None
_stats: dict[str, int] = {
    "steps": 0,
    "tools": 0,
    "ai_calls": 0,
    "discarded": 0,
    "validated": 0,
}
_ai_call_count = 0


def init(monitor_bot: Bot | None = None) -> None:
    """Bind monitor bot instance (from Application.bot or standalone Bot)."""
    global _bot
    if monitor_bot is not None:
        _bot = monitor_bot
    elif MONITOR_BOT_TOKEN:
        _bot = Bot(token=MONITOR_BOT_TOKEN)
    else:
        _bot = None


def is_enabled() -> bool:
    return bool(_bot and MONITOR_CHAT_ID)


def get_stream_target() -> tuple[Bot | None, int | None]:
    """Return (monitor bot, chat_id) for live tool output streaming."""
    if not is_enabled():
        return None, None
    try:
        return _bot, int(MONITOR_CHAT_ID)
    except (TypeError, ValueError):
        return None, None


async def _send(text: str) -> None:
    if not is_enabled():
        return
    try:
        chat_id = int(MONITOR_CHAT_ID)
        await _bot.send_message(
            chat_id=chat_id,
            text=text[:4096],
            parse_mode=ParseMode.MARKDOWN,
            disable_web_page_preview=True,
        )
    except Exception:
        try:
            await _bot.send_message(chat_id=int(MONITOR_CHAT_ID), text=text[:4096])
        except Exception as exc:
            log.debug("Monitor send failed: %s", exc)


async def hunt_started(target: str, hunt_type: str, local_path: str | None = None) -> None:
    _stats.update(steps=0, tools=0, ai_calls=0, discarded=0, validated=0)
    global _ai_call_count
    _ai_call_count = 0
    lp = f"\n📂 `{local_path}`" if local_path else ""
    await _send(f"🚀 *Hunt started*\nTarget: `{target}`\nMode: {hunt_type}{lp}")


async def step_thought(step: int | str, content: str) -> None:
    _stats["steps"] += 1
    preview = (content or "")[:400]
    await _send(f"🧠 *Step {step}*\n{preview}")


async def step_action(step: int | str, tool: str, target: str) -> float | None:
    """Returns start timestamp for tool timing."""
    _stats["steps"] += 1
    await _send(f"⚡ *Step {step}* | `{tool}` on `{target}`")
    return time.monotonic()


async def tool_running(command: str) -> None:
    """Stream the exact shell command before execution."""
    cmd = (command or "").strip()[:800]
    await _send(f"⚡ *RUNNING:*\n`{cmd or '(no command)'}`")


async def tool_output(tool: str, result: dict) -> None:
    """Stream verified tool result preview (proves tool actually ran)."""
    out = result.get("output") or ""
    err = result.get("error") or ""
    ran = result.get("ran", False)
    preview = (out[:200] if out else err[:200] or "(empty)")[:200]
    safe = preview.replace("```", "'''")
    status = "✅ ran" if ran else "❌ failed"
    await _send(
        f"📤 *OUTPUT* ({len(out)} chars) {status} | `{tool}`\n"
        f"```\n{safe}\n```"
    )


async def hallucination_blocked(source: str, detail: str = "") -> None:
    """Alert when AI tries to report findings without verified tool output."""
    extra = f"\n{detail[:200]}" if detail else ""
    await _send(
        f"🚫 *Hallucination blocked*\n"
        f"Source: {source}\n"
        f"No verified tool output preceded this.{extra}"
    )


async def tool_finished(step: int | str, tool: str, started_at: float | None) -> None:
    _stats["tools"] += 1
    if started_at is not None:
        duration = time.monotonic() - started_at
        await _send(f"⏱ Step {step} | {tool} | {duration:.1f}s")
    else:
        await _send(f"⏱ Step {step} | {tool} | done")


async def ai_call(approx_tokens: int | None = None) -> None:
    global _ai_call_count
    _ai_call_count += 1
    _stats["ai_calls"] += 1
    tok = f" | ~{approx_tokens} tokens" if approx_tokens else ""
    await _send(f"🧠 AI call #{_ai_call_count}{tok}")


async def discarded(title: str, confidence: int, reason: str = "") -> None:
    _stats["discarded"] += 1
    reason_bit = f" — {reason[:80]}" if reason else ""
    await _send(f"🗑 Discarded: \"{title[:60]}\" (confidence {confidence}/10){reason_bit}")


async def validated_queued(title: str, confidence: int) -> None:
    _stats["validated"] += 1
    await _send(f"✅ Validated finding queued for report\n`{title[:80]}` ({confidence}/10)")


async def session_status(
    target: str,
    hunt_type: str,
    tools_used: list[str],
    *,
    hunting: bool = True,
) -> None:
    state = "active" if hunting else "idle"
    await _send(
        f"📊 *Session* ({state})\n"
        f"Target: `{target}` | {hunt_type}\n"
        f"Tools: {', '.join(tools_used) if tools_used else 'none'}\n"
        f"Validated: {_stats['validated']} | Discarded: {_stats['discarded']}"
    )


async def hunt_done(summary: str) -> None:
    await _send(
        f"✅ *Hunt complete*\n"
        f"Validated: {_stats['validated']} | Discarded: {_stats['discarded']} | "
        f"AI calls: {_stats['ai_calls']} | Tools: {_stats['tools']}\n\n"
        f"{summary[:500]}"
    )


def get_stats() -> dict[str, Any]:
    return dict(_stats)
