"""Per-user hunting session state with disk persistence."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

SESSION_FILE = os.getenv("SESSION_FILE", os.path.join(os.path.dirname(__file__), "data", "dapa_sessions.json"))

_sessions: dict[str, dict[str, Any]] = {}


def _ensure_data_dir() -> None:
    directory = os.path.dirname(SESSION_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)


def _load_from_disk() -> None:
    global _sessions
    if not os.path.exists(SESSION_FILE):
        return
    try:
        with open(SESSION_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            _sessions = data
    except Exception:
        _sessions = {}


def _save_to_disk() -> None:
    _ensure_data_dir()
    try:
        with open(SESSION_FILE, "w", encoding="utf-8") as f:
            json.dump(_sessions, f, indent=2, default=list)
    except Exception:
        pass


def _new_session() -> dict[str, Any]:
    return {
        "target": None,
        "history": [],
        "findings": [],
        "tools_used": [],
        "started_at": None,
        "hunt_type": None,
        "hunting": False,
        "scope_data": None,
        "scope_url": None,
        "local_path": None,
        "contract_address": None,
        "validated_findings": [],
        "last_real_tool_output": False,
        "repo_source_corpus": "",
        "repo_clone_path": None,
        "asset_inventory": None,
        "github_url": None,
    }


def get_user_session(user_id: int) -> dict[str, Any]:
    global _sessions
    if not _sessions:
        _load_from_disk()

    uid = str(user_id)
    if uid not in _sessions:
        _sessions[uid] = _new_session()
        _save_to_disk()
    return _sessions[uid]


def update_user_session(user_id: int, **kwargs: Any) -> dict[str, Any]:
    session = get_user_session(user_id)
    session.update(kwargs)
    _save_to_disk()
    return session


def clear_user_session(user_id: int) -> None:
    global _sessions
    uid = str(user_id)
    _sessions[uid] = _new_session()
    _save_to_disk()


def start_hunt(
    user_id: int,
    target: str,
    hunt_type: str,
    *,
    local_path: str | None = None,
    contract_address: str | None = None,
) -> dict[str, Any]:
    session = get_user_session(user_id)
    session.update({
        "target": target,
        "hunt_type": hunt_type,
        "hunting": True,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "tools_used": [],
        "history": [],
        "local_path": local_path,
        "contract_address": contract_address or (
            target if target and str(target).startswith("0x") else None
        ),
    })
    _save_to_disk()
    return session


def append_history(user_id: int, role: str, content: str) -> None:
    session = get_user_session(user_id)
    session.setdefault("history", []).append({"role": role, "content": content})
    _save_to_disk()


def mark_tool_used(user_id: int, tool: str) -> bool:
    """Return True if tool was already used this session."""
    session = get_user_session(user_id)
    used = session.setdefault("tools_used", [])
    if tool in used:
        return True
    used.append(tool)
    _save_to_disk()
    return False


def add_finding(user_id: int, finding: dict[str, Any]) -> None:
    session = get_user_session(user_id)
    session.setdefault("findings", []).append(finding)
    _save_to_disk()


def add_validated_finding(user_id: int, finding: dict[str, Any]) -> None:
    session = get_user_session(user_id)
    session.setdefault("validated_findings", []).append(finding)
    _save_to_disk()


def format_status(user_id: int) -> str:
    session = get_user_session(user_id)
    target = session.get("target") or "none"
    hunt_type = session.get("hunt_type") or "idle"
    tools = session.get("tools_used") or []
    findings = session.get("findings") or []
    started = session.get("started_at") or "—"
    hunting = "🟢 active" if session.get("hunting") else "⚪ idle"
    scope = "✅ loaded" if session.get("scope_data") else "❌ not loaded"
    try:
        from ai_client import active_provider_label
        ai = active_provider_label()
    except Exception:
        ai = "unknown"

    return (
        f"📊 *DAPA Session Status*\n\n"
        f"AI: `{ai}`\n"
        f"State: {hunting}\n"
        f"Target: `{target}`\n"
        f"Local path: `{session.get('local_path') or 'none'}`\n"
        f"Hunt type: {hunt_type}\n"
        f"Started: {started}\n"
        f"Scope: {scope}\n"
        f"Tools run: {len(tools)} ({', '.join(tools) if tools else 'none'})\n"
        f"Findings: {len(findings)}\n\n"
        f"Use `/triage` to rank findings or `/clear` to reset."
    )
