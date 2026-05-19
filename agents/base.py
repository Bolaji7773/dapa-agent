"""Shared types and helpers for specialist agents."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

SendFn = Callable[[str], Awaitable[None]]


@dataclass
class AgentFinding:
    title: str
    severity: str
    description: str
    source_agent: str
    confidence: int = 7
    poc: str = ""
    raw_output: str = ""
    references: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "source_agent": self.source_agent,
            "confidence": self.confidence,
            "poc": self.poc,
            "raw_output": self.raw_output[:2000],
            "references": self.references,
        }


@dataclass
class ReconResult:
    target: str
    subdomains: list[str] = field(default_factory=list)
    live_urls: list[str] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    raw_output: str = ""


@dataclass
class HuntContext:
    user_id: int
    target: str
    hunt_type: str
    session_id: int | None = None
    local_path: str | None = None
    contract_address: str | None = None
    github_url: str | None = None
    bot: Any = None
    send_user: SendFn | None = None
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    active_agents: list[str] = field(default_factory=list)
    prefetch: str = ""
    hunt_stats: dict[str, Any] = field(default_factory=dict)

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def check_cancel(self) -> None:
        if self.cancelled():
            raise asyncio.CancelledError("Hunt stopped by user")

    async def notify(self, msg: str) -> None:
        if self.send_user:
            try:
                await self.send_user(msg)
            except Exception:
                pass


@dataclass
class AgentResult:
    agent_name: str
    findings: list[AgentFinding] = field(default_factory=list)
    raw_output: str = ""
    error: str = ""

    def ok(self) -> bool:
        return not self.error
