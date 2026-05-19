"""Per-user hunt cancellation and active agent tracking."""

from __future__ import annotations

import asyncio
from typing import Any

_lock = asyncio.Lock()
_active: dict[int, dict[str, Any]] = {}


async def register_hunt(user_id: int) -> asyncio.Event:
    async with _lock:
        ev = asyncio.Event()
        _active[user_id] = {"cancel": ev, "agents": []}
        return ev


async def stop_hunt(user_id: int) -> bool:
    async with _lock:
        entry = _active.get(user_id)
        if not entry:
            return False
        entry["cancel"].set()
        return True


async def is_hunt_active(user_id: int) -> bool:
    async with _lock:
        return user_id in _active


async def set_active_agents(user_id: int, agents: list[str]) -> None:
    async with _lock:
        if user_id in _active:
            _active[user_id]["agents"] = list(agents)


async def get_active_agents(user_id: int) -> list[str]:
    async with _lock:
        entry = _active.get(user_id)
        return list(entry["agents"]) if entry else []


async def clear_hunt(user_id: int) -> None:
    async with _lock:
        _active.pop(user_id, None)
