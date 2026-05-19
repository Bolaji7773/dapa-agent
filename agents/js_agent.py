"""JavaScript / SPA specialist — bundle hints, client-side API discovery."""

from __future__ import annotations

import logging
import re
import shlex
from urllib.parse import urljoin, urlparse

from agents.base import AgentFinding, AgentResult, HuntContext, ReconResult
from asset_inventory import add_endpoints
from tool_runner import verified_run

log = logging.getLogger("dapa.js")

API_PATTERNS = re.compile(
    r"(?:fetch|axios\.|\.get|\.post|XMLHttpRequest|/api/|/graphql|"
    r"Bearer\s+[A-Za-z0-9\-_.]+|localStorage\.|sessionStorage\.)",
    re.IGNORECASE,
)
ENDPOINT_RE = re.compile(
    r"['\"](?P<path>(?:https?://[A-Za-z0-9_\-./?=&%]+|/[^'\"]+))['\"]",
)


def _normalize_js_path(js_url: str, path: str) -> str | None:
    if path.startswith("http"):
        return path
    if path.startswith("//"):
        parsed = urlparse(js_url)
        scheme = parsed.scheme or "https"
        return f"{scheme}:{path}"
    if path.startswith("/"):
        parsed = urlparse(js_url)
        return f"{parsed.scheme}://{parsed.netloc}{path}"
    if path.startswith("./") or path.startswith("../"):
        return urljoin(js_url, path)
    return None


async def _fetch_js_asset(ctx: HuntContext, js_url: str) -> tuple[list[str], str]:
    """Fetch JS asset once and extract endpoint-like strings."""
    cmd = f"curl -sL {shlex.quote(js_url)} | head -c 500000"
    r = await verified_run(cmd, user_id=ctx.user_id, timeout=60)
    if not r.get("ran") or not r.get("output"):
        return [], ""

    body = r["output"]
    hits: list[str] = []
    for m in ENDPOINT_RE.finditer(body):
        path = m.group("path")
        normalized = _normalize_js_path(js_url, path)
        if normalized and len(normalized) > 5 and normalized not in hits:
            hits.append(normalized)
    return hits[:40], body


async def run(
    ctx: HuntContext,
    recon: ReconResult | None = None,
) -> AgentResult:
    ctx.check_cancel()
    name = "js_agent"
    ctx.active_agents.append(name)
    await ctx.notify("📜 JS agent: analyzing client-side assets…")

    js_files = list(recon.js_files if recon else [])[:25]
    parts: list[str] = []
    findings: list[AgentFinding] = []
    endpoints: set[str] = set()

    if not js_files:
        target_host = ctx.target.replace("https://", "").replace("http://", "").strip("/")
        katana_cmd = f"katana -u https://{shlex.quote(target_host)} -jc -silent -d 2"
        r = await verified_run(katana_cmd, user_id=ctx.user_id, timeout=120)
        if r.get("ran") and r.get("output"):
            for line in r["output"].splitlines():
                if ".js" in line:
                    candidate = line.strip().split()[0] if line.strip() else line
                    js_files.append(candidate)

    for js_url in js_files[:15]:
        ctx.check_cancel()
        if not js_url.startswith("http"):
            continue

        paths, body = await _fetch_js_asset(ctx, js_url)
        if paths:
            parts.append(f"JS {js_url[:80]} → {len(paths)} path hints")
            endpoints.update(paths)

        if API_PATTERNS.search(body):
            findings.append(
                AgentFinding(
                    title=f"Sensitive client patterns in {js_url[:60]}",
                    severity="MEDIUM",
                    description="JS contains fetch/API/auth/storage patterns — manual review",
                    source_agent="js_agent",
                    raw_output=body[:1500],
                    references="OWASP ASVS — client-side storage / API exposure",
                )
            )

    if endpoints:
        add_endpoints(ctx.user_id, list(endpoints))

    raw_output = []
    if parts:
        raw_output.extend(parts[:20])
    else:
        raw_output.append(f"Scanned {len(js_files)} JS URLs")
    raw_output.append(f"Discovered {len(endpoints)} JS endpoint hints")

    return AgentResult(
        agent_name=name,
        findings=findings[:10],
        raw_output="\n".join(raw_output),
    )
