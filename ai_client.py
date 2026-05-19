"""DeepSeek AI client (OpenAI-compatible) with per-user rate limiting."""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import AsyncOpenAI

from rate_limiter import check_rate_limit

_ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(_ENV_FILE, override=True)

log = logging.getLogger("dapa.ai")

DEEPSEEK_KEY = os.getenv("DEEPSEEK_API_KEY", "").strip()
DEEPSEEK_MODEL = os.getenv("DEFAULT_MODEL", "deepseek-v4-flash")
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
DEEPSEEK_THINKING = os.getenv("DEEPSEEK_THINKING", "true").strip().lower() in ("1", "true", "yes")

MAX_TOKENS = int(os.getenv("AI_MAX_TOKENS", "4096"))
CHAT_MAX_TOKENS = int(os.getenv("AI_CHAT_MAX_TOKENS", "1000"))
AI_RATE_MAX = int(os.getenv("AI_RATE_MAX", "10"))
AI_RATE_WINDOW = float(os.getenv("AI_RATE_WINDOW", "60"))

CHAT_SYSTEM = """You are DAPA — a senior bug bounty hunter and security researcher on Telegram.
Respond conversationally, be direct and technical. Reference session context when provided.
Do NOT output JSON unless explicitly asked. Never repeat information already in the conversation."""

ANTI_HALLUCINATION_ABSOLUTE = """
CRITICAL RULES — NEVER BREAK THESE:
1. You NEVER write Solidity code from memory
2. You NEVER simulate what a tool would output
3. You NEVER invent contract function names
4. You NEVER guess what a file contains
5. If you have no real tool output, say ONLY:
   "BLOCKED: I have no real data to work with."
   Then stop. No explanations. No alternatives.
6. You NEVER apologize for fabricating — just never fabricate in the first place.

ABSOLUTE RULE: You must never write, invent, imagine or simulate code, contract snippets,
tool output, or findings.
If you did not receive real output from a tool, your ONLY allowed response is:
"BLOCKED: No real tool output received."
Then stop completely.
Breaking this rule makes the agent dangerous and useless. There are no exceptions.
"""

HUNT_SYSTEM = (
    """You are DAPA. You have a real Linux shell on the hunt machine.
You MUST run bash commands to get real output. Never describe what you would do.
Never simulate terminal output. Never invent findings.

"""
    + ANTI_HALLUCINATION_ABSOLUTE.strip()
    + """

CRITICAL: If you cannot run a real command, respond with done:false and message:
"BLOCKED: <reason>" — do not continue.

You may ONLY cite vulnerabilities that appear in "Real tool output:" blocks in this chat.

RULES:
- Respond ONLY with valid JSON (no markdown fences, no extra text).
- "command" must be the exact bash one-liner to execute (required unless done:true).
- Do not repeat commands already listed in tools_used.
- Focus on HIGH/CRITICAL: reentrancy, access control, logic bugs, flash loans, drains.
- Skip noise: pragma, gas, informational-only, view-function events.

JSON schema (every step):
{
  "thought": "reasoning",
  "action": "short label e.g. slither, nuclei, forge, done",
  "command": "exact bash command to run",
  "message": "one line status for user",
  "done": false
}

When finished (only after real tool output exists):
{
  "thought": "final summary",
  "action": "done",
  "command": "",
  "message": "full findings report citing only real tool output",
  "done": true
}

Example commands:
- subfinder -d example.com -silent
- nuclei -u https://example.com -severity critical,high -silent
- cd /tmp/dapa-target && forge build
- slither /tmp/dapa-target/src
- semgrep --config p/defi --config p/smart-contracts /tmp/dapa-target/src --quiet

VULNERABILITY REFERENCES (required in reports):
- Web bugs: cite the relevant OWASP Top 10 category (e.g. OWASP A01:2021 Broken Access Control).
- Smart contract bugs: cite SWC Registry IDs (e.g. SWC-107 Reentrancy — https://swcregistry.io).
"""
)

# Alias for imports expecting REACT_SYSTEM
REACT_SYSTEM = HUNT_SYSTEM

_client: AsyncOpenAI | None = None


def _get_client() -> AsyncOpenAI:
    global _client
    if _client is None:
        if not DEEPSEEK_KEY:
            raise ValueError("DEEPSEEK_API_KEY not set in agent/.env")
        _client = AsyncOpenAI(
            api_key=DEEPSEEK_KEY,
            base_url=DEEPSEEK_BASE_URL,
        )
    return _client


async def ai_chat(
    messages: list[dict[str, str]],
    system_prompt: str,
    *,
    max_tokens: int | None = None,
    thinking: bool | None = None,
) -> tuple[str, dict[str, int]]:
    """Low-level DeepSeek chat completion. Returns (content, usage_dict)."""
    client = _get_client()
    use_thinking = DEEPSEEK_THINKING if thinking is None else thinking

    kwargs: dict[str, Any] = {
        "model": DEEPSEEK_MODEL,
        "messages": [{"role": "system", "content": system_prompt}] + messages,
        "max_tokens": max_tokens or MAX_TOKENS,
        "temperature": 0.2,
    }
    if use_thinking:
        kwargs["extra_body"] = {"thinking": {"type": "enabled"}}

    try:
        response = await client.chat.completions.create(**kwargs)
    except TypeError:
        kwargs.pop("extra_body", None)
        response = await client.chat.completions.create(**kwargs)

    content = response.choices[0].message.content or ""
    usage: dict[str, int] = {}
    if response.usage:
        usage = {
            "prompt_tokens": getattr(response.usage, "prompt_tokens", 0) or 0,
            "completion_tokens": getattr(response.usage, "completion_tokens", 0) or 0,
            "total_tokens": getattr(response.usage, "total_tokens", 0) or 0,
        }
    return content, usage


async def chat(
    user_id: int,
    messages: list[dict[str, str]],
    *,
    hunting: bool = False,
    skill_context: str | None = None,
) -> tuple[str | None, str | None, dict[str, int]]:
    """Send conversation to DeepSeek. Returns (content, error_message, usage)."""
    if not DEEPSEEK_KEY:
        return None, "❌ DEEPSEEK_API_KEY not set in agent/.env", {}

    rate_key = f"ai:{user_id}"
    allowed, wait = check_rate_limit(rate_key, AI_RATE_MAX, AI_RATE_WINDOW)
    if not allowed:
        return None, f"Easy bro, wait {wait:.0f}s 🔒", {}

    system = HUNT_SYSTEM if hunting else CHAT_SYSTEM
    if skill_context and hunting:
        system = f"{skill_context.strip()}\n\n---\n\n{system}"
    tokens = MAX_TOKENS if hunting else CHAT_MAX_TOKENS

    try:
        content, usage = await ai_chat(messages, system, max_tokens=tokens, thinking=hunting)
        return content, None, usage
    except Exception as exc:
        log.exception("DeepSeek API error")
        return None, f"❌ DeepSeek error: {exc}", {}


def parse_hunt_json(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)

    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None

    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


async def ask_simple(user_id: int, prompt: str, skill: str = "") -> str:
    content = skill + "\n\n" + prompt if skill else prompt
    result, err, _ = await chat(user_id, [{"role": "user", "content": content}], hunting=False)
    return err or result or "❌ Empty AI response."


def active_provider_label() -> str:
    if not DEEPSEEK_KEY:
        return "none (set DEEPSEEK_API_KEY)"
    thinking = " + thinking" if DEEPSEEK_THINKING else ""
    return f"deepseek/{DEEPSEEK_MODEL}{thinking}"
