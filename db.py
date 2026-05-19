"""
PostgreSQL persistence for DAPA sessions and findings (asyncpg).
Falls back to in-memory store when DATABASE_URL is unset.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)

log = logging.getLogger("dapa.db")

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
FALLBACK_DB = Path(__file__).resolve().parent / "data" / "dapa_pg_fallback.json"

_pool = None
_mem: dict[str, Any] = {"sessions": [], "findings": [], "discarded": []}
_next_id = {"sessions": 1, "findings": 1, "discarded": 1}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load_fallback() -> None:
    global _mem, _next_id
    if not FALLBACK_DB.exists():
        return
    try:
        data = json.loads(FALLBACK_DB.read_text(encoding="utf-8"))
        _mem = data.get("data", _mem)
        _next_id = data.get("next_id", _next_id)
    except Exception as exc:
        log.warning("Could not load fallback DB: %s", exc)


def _save_fallback() -> None:
    FALLBACK_DB.parent.mkdir(parents=True, exist_ok=True)
    FALLBACK_DB.write_text(
        json.dumps({"data": _mem, "next_id": _next_id}, indent=2, default=str),
        encoding="utf-8",
    )


async def init_db() -> bool:
    """Create pool and tables. Returns True if PostgreSQL is active."""
    global _pool
    if not DATABASE_URL:
        _load_fallback()
        log.info("DATABASE_URL not set — using JSON fallback at %s", FALLBACK_DB)
        return False

    try:
        import asyncpg
    except ImportError:
        log.warning("asyncpg not installed — pip install asyncpg")
        _load_fallback()
        return False

    try:
        _pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5)
        async with _pool.acquire() as conn:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id SERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL,
                    target TEXT NOT NULL,
                    started_at TIMESTAMPTZ DEFAULT NOW(),
                    status TEXT DEFAULT 'running'
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id SERIAL PRIMARY KEY,
                    session_id INT REFERENCES sessions(id),
                    title TEXT NOT NULL,
                    severity TEXT,
                    confidence INT,
                    description TEXT,
                    poc TEXT,
                    reported_at TIMESTAMPTZ DEFAULT NOW()
                );
                CREATE TABLE IF NOT EXISTS discarded (
                    id SERIAL PRIMARY KEY,
                    session_id INT,
                    title TEXT,
                    reason TEXT,
                    discarded_at TIMESTAMPTZ DEFAULT NOW()
                );
                """
            )
        log.info("PostgreSQL connected")
        return True
    except Exception as exc:
        log.warning("PostgreSQL init failed: %s — using fallback", exc)
        _pool = None
        _load_fallback()
        return False


async def close_db() -> None:
    global _pool
    if _pool:
        await _pool.close()
        _pool = None


async def create_session(user_id: int, target: str, status: str = "running") -> int:
    if _pool:
        async with _pool.acquire() as conn:
            row = await conn.fetchrow(
                "INSERT INTO sessions (user_id, target, status) VALUES ($1, $2, $3) RETURNING id",
                user_id,
                target,
                status,
            )
            return int(row["id"])

    sid = _next_id["sessions"]
    _next_id["sessions"] += 1
    _mem["sessions"].append({
        "id": sid,
        "user_id": user_id,
        "target": target,
        "started_at": _now().isoformat(),
        "status": status,
    })
    _save_fallback()
    return sid


async def update_session_status(session_id: int, status: str) -> None:
    if _pool:
        async with _pool.acquire() as conn:
            await conn.execute("UPDATE sessions SET status = $1 WHERE id = $2", status, session_id)
        return
    for s in _mem["sessions"]:
        if s["id"] == session_id:
            s["status"] = status
            break
    _save_fallback()


async def save_finding(
    session_id: int,
    title: str,
    severity: str,
    confidence: int,
    description: str,
    poc: str = "",
) -> int:
    if _pool:
        async with _pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO findings (session_id, title, severity, confidence, description, poc)
                VALUES ($1, $2, $3, $4, $5, $6) RETURNING id
                """,
                session_id,
                title,
                severity,
                confidence,
                description,
                poc,
            )
            return int(row["id"])

    fid = _next_id["findings"]
    _next_id["findings"] += 1
    _mem["findings"].append({
        "id": fid,
        "session_id": session_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "description": description,
        "poc": poc,
        "reported_at": _now().isoformat(),
    })
    _save_fallback()
    return fid


async def save_discarded(session_id: int, title: str, reason: str) -> int:
    if _pool:
        async with _pool.acquire() as conn:
            row = await conn.fetchrow(
                "INSERT INTO discarded (session_id, title, reason) VALUES ($1, $2, $3) RETURNING id",
                session_id,
                title,
                reason,
            )
            return int(row["id"])

    did = _next_id["discarded"]
    _next_id["discarded"] += 1
    _mem["discarded"].append({
        "id": did,
        "session_id": session_id,
        "title": title,
        "reason": reason,
        "discarded_at": _now().isoformat(),
    })
    _save_fallback()
    return did


async def get_session_stats(user_id: int) -> dict[str, Any]:
    if _pool:
        async with _pool.acquire() as conn:
            session = await conn.fetchrow(
                """
                SELECT * FROM sessions WHERE user_id = $1
                ORDER BY started_at DESC LIMIT 1
                """,
                user_id,
            )
            if not session:
                return {"active": False}
            sid = session["id"]
            validated = await conn.fetchval(
                "SELECT COUNT(*) FROM findings WHERE session_id = $1", sid
            )
            discarded = await conn.fetchval(
                "SELECT COUNT(*) FROM discarded WHERE session_id = $1", sid
            )
            return {
                "active": session["status"] == "running",
                "session_id": sid,
                "target": session["target"],
                "status": session["status"],
                "validated": validated,
                "discarded": discarded,
                "started_at": str(session["started_at"]),
            }

    sessions = [s for s in _mem["sessions"] if s["user_id"] == user_id]
    if not sessions:
        return {"active": False}
    s = sessions[-1]
    sid = s["id"]
    validated = sum(1 for f in _mem["findings"] if f["session_id"] == sid)
    discarded = sum(1 for d in _mem["discarded"] if d["session_id"] == sid)
    return {
        "active": s.get("status") == "running",
        "session_id": sid,
        "target": s["target"],
        "status": s.get("status", "unknown"),
        "validated": validated,
        "discarded": discarded,
        "started_at": s.get("started_at", ""),
    }


async def get_history(user_id: int, limit: int = 10) -> list[dict[str, Any]]:
    if _pool:
        async with _pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT f.*, s.target FROM findings f
                JOIN sessions s ON s.id = f.session_id
                WHERE s.user_id = $1
                ORDER BY f.reported_at DESC LIMIT $2
                """,
                user_id,
                limit,
            )
            return [dict(r) for r in rows]

    session_ids = {s["id"] for s in _mem["sessions"] if s["user_id"] == user_id}
    items = [f for f in _mem["findings"] if f["session_id"] in session_ids]
    items.sort(key=lambda x: x.get("reported_at", ""), reverse=True)
    return items[:limit]
