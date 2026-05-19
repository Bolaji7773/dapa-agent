"""Persistent asset inventory per hunt session (memory-backed)."""

from __future__ import annotations

from typing import Any

from agents.base import ReconResult
from session import get_user_session, update_user_session


def _empty_inventory() -> dict[str, Any]:
    return {
        "subdomains": [],
        "live_urls": [],
        "js_files": [],
        "endpoints": [],
        "target": "",
    }


def save_recon(user_id: int, recon: ReconResult) -> dict[str, Any]:
    """Merge recon output into session asset inventory."""
    session = get_user_session(user_id)
    inv = session.get("asset_inventory") or _empty_inventory()

    def _merge(key: str, new_items: list[str], limit: int = 500) -> None:
        seen = set(inv.get(key, []))
        for item in new_items:
            if item and item not in seen:
                seen.add(item)
        inv[key] = list(seen)[:limit]

    _merge("subdomains", recon.subdomains, 200)
    _merge("live_urls", recon.live_urls, 200)
    _merge("js_files", recon.js_files, 100)
    _merge("endpoints", getattr(recon, "endpoints", []) or [], 300)
    inv["target"] = recon.target or inv.get("target", "")

    update_user_session(user_id, asset_inventory=inv)
    return inv


def get_inventory(user_id: int) -> dict[str, Any]:
    return get_user_session(user_id).get("asset_inventory") or _empty_inventory()


def add_endpoints(user_id: int, endpoints: list[str]) -> None:
    inv = get_inventory(user_id)
    seen = set(inv.get("endpoints", []))
    for ep in endpoints:
        if ep:
            seen.add(ep)
    inv["endpoints"] = list(seen)[:500]
    update_user_session(user_id, asset_inventory=inv)


def inventory_summary(user_id: int) -> str:
    inv = get_inventory(user_id)
    return (
        f"Assets: {len(inv.get('subdomains', []))} subdomains, "
        f"{len(inv.get('live_urls', []))} URLs, "
        f"{len(inv.get('js_files', []))} JS files, "
        f"{len(inv.get('endpoints', []))} endpoints"
    )
