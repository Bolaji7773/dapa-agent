"""
GitHub repo lifecycle for hunts — clone from chat, reuse across agents, cleanup once.
"""

from __future__ import annotations

import logging
import os
import re

from repo_audit import DAPA_REPO_DIR, clone_repo, cleanup_repo
from session import get_user_session, update_user_session

log = logging.getLogger("dapa.repo_manager")

GITHUB_RE = re.compile(
    r"https://github\.com/[\w\.\-]+/[\w\.\-]+(?:\.git)?/?",
    re.IGNORECASE,
)


def is_github_url(text: str) -> bool:
    return bool(GITHUB_RE.search((text or "").strip()))


def normalize_github_url(url: str) -> str:
    m = GITHUB_RE.search(url or "")
    if m:
        return m.group(0).rstrip("/")
    return (url or "").strip().rstrip("/")


async def ensure_repo_for_hunt(
    user_id: int,
    github_url: str | None,
    local_path: str | None = None,
    *,
    force_refresh: bool = False,
) -> tuple[str | None, str]:
    """
    Ensure a repo is available on disk for this hunt.
    - User-supplied local_path wins only if it exists AND no GitHub URL was given.
    - Otherwise clone GitHub URL to DAPA_REPO_DIR and cache path in session.
    Returns (repo_path, status_message).
    """
    gh = normalize_github_url(github_url) if github_url else None

    if gh:
        session = get_user_session(user_id)
        cached_path = session.get("repo_clone_path")
        cached_url = session.get("github_url")

        if (
            not force_refresh
            and cached_path
            and cached_url == gh
            and os.path.isdir(cached_path)
        ):
            update_user_session(
                user_id,
                local_path=cached_path,
                github_url=gh,
            )
            return cached_path, f"♻️ Reusing cached clone at `{cached_path}`"

        ok, msg = await clone_repo(gh, DAPA_REPO_DIR)
        if not ok:
            return None, f"❌ Clone failed:\n{msg}"

        _index_repo_sources(user_id, DAPA_REPO_DIR, gh)
        return DAPA_REPO_DIR, f"📥 Cloned `{gh}` → `{DAPA_REPO_DIR}`"

    if local_path and os.path.isdir(local_path):
        update_user_session(user_id, local_path=local_path, repo_clone_path=local_path)
        return local_path, f"📂 Using local path `{local_path}`"

    return None, "No GitHub URL in message and no valid local repo path."


def _index_repo_sources(user_id: int, repo_path: str, github_url: str) -> None:
    """Load .sol corpus into session for validator + contract agents."""
    try:
        from tool_runner import read_repo_sol_sources

        corpus, _paths = read_repo_sol_sources(repo_path)
        update_user_session(
            user_id,
            repo_clone_path=repo_path,
            local_path=repo_path,
            github_url=github_url,
            repo_source_corpus=corpus or "",
            last_real_tool_output=True,
        )
    except Exception as exc:
        log.warning("Could not index repo sources: %s", exc)
        update_user_session(
            user_id,
            repo_clone_path=repo_path,
            local_path=repo_path,
            github_url=github_url,
            last_real_tool_output=True,
        )


def release_repo_clone(user_id: int, *, cleanup_disk: bool = True) -> str:
    """Clear session clone metadata; optionally remove /tmp/dapa-target."""
    update_user_session(
        user_id,
        repo_clone_path=None,
        github_url=None,
    )
    if not cleanup_disk:
        return "Clone metadata cleared (files kept on disk)."
    try:
        return cleanup_repo()
    except Exception as exc:
        return f"[cleanup] {exc}"
