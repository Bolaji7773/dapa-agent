"""Recon specialist — subdomains, CT, live hosts, URLs, JS files."""

from __future__ import annotations

import logging
import os
import re
import shlex
import tempfile
from urllib.parse import urlparse

from agents.base import AgentResult, HuntContext, ReconResult
from asset_inventory import save_recon
from scope_engine import ScopeEngine, target_domain
from tool_runner import verified_run

log = logging.getLogger("dapa.recon")

DOMAIN_RE = re.compile(
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}",
)


def _extract_domains(text: str, root: str) -> set[str]:
    root = root.lower().lstrip(".")
    found: set[str] = set()
    for m in DOMAIN_RE.findall(text):
        d = m.lower().rstrip(".")
        if d == root or d.endswith(f".{root}"):
            found.add(d)
    return found


def _extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("http"):
            urls.append(line.split()[0])
    return urls


async def _run_optional(ctx: HuntContext, cmd: str, label: str) -> str:
    """Run tool if binary exists; return output or empty."""
    r = await verified_run(cmd, user_id=ctx.user_id, timeout=180)
    out = (r.get("output") or "").strip()
    if r.get("ran") and out:
        return f"$ {label}\n{out[:2500]}"
    if r.get("error"):
        return f"[{label} skip] {r['error'][:120]}"
    return ""


async def run(ctx: HuntContext) -> tuple[AgentResult, ReconResult]:
    ctx.check_cancel()
    name = "recon_agent"
    ctx.active_agents.append(name)
    await ctx.notify("🔭 Recon agent: layered asset discovery…")

    root = target_domain(ctx.target)
    parts: list[str] = []
    subdomains: set[str] = {root}
    live_urls: list[str] = []
    js_files: list[str] = []
    endpoints: list[str] = []

    scope = ScopeEngine(allowed_domains=[root])

    # Layer 1 — passive subdomain enumeration
    passive_cmds = [
        (f"subfinder -d {shlex.quote(root)} -silent", "subfinder"),
        (f"assetfinder --subs-only {shlex.quote(root)} 2>/dev/null", "assetfinder"),
        (f"amass enum -passive -d {shlex.quote(root)} -silent 2>/dev/null", "amass"),
    ]
    for cmd, label in passive_cmds:
        ctx.check_cancel()
        block = await _run_optional(ctx, cmd, label)
        if block:
            parts.append(block)
            for d in _extract_domains(block, root):
                subdomains.add(d)

    # Certificate transparency (crt.sh)
    ct_cmd = (
        f"curl -s 'https://crt.sh/?q=%25.{shlex.quote(root)}&output=json' "
        f"| head -c 500000"
    )
    ct_block = await _run_optional(ctx, ct_cmd, "crt.sh")
    if ct_block:
        parts.append(ct_block)
        for d in _extract_domains(ct_block, root):
            subdomains.add(d)

    # Layer 2 — probe live hosts
    subs_file = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            delete=False,
            prefix=f"dapa-subs-{ctx.user_id}-",
            suffix=".txt",
        ) as f:
            f.write("\n".join(sorted(subdomains)[:300]))
            subs_file = f.name
    except OSError:
        subs_file = None

    try:
        source = shlex.quote(subs_file) if subs_file else shlex.quote(root)
        httpx_cmd = (
            f"cat {source} 2>/dev/null | httpx -silent "
            f"-status-code -title -tech-detect -follow-redirects -threads 50"
        )
        httpx_block = await _run_optional(ctx, httpx_cmd, "httpx")
    finally:
        if subs_file:
            try:
                os.remove(subs_file)
            except OSError:
                pass
    if httpx_block:
        parts.append(httpx_block)
        live_urls.extend(_extract_urls(httpx_block))

    # Layer 3 — historical + crawl
    crawl_cmds = [
        (f"echo {shlex.quote(root)} | gau --threads 5 2>/dev/null", "gau"),
        (f"echo {shlex.quote(root)} | waybackurls 2>/dev/null", "waybackurls"),
        (f"echo https://{shlex.quote(root)} | hakrawler -depth 2 -plain 2>/dev/null", "hakrawler"),
        (f"katana -u https://{shlex.quote(root)} -depth 3 -silent -jc 2>/dev/null", "katana"),
    ]
    for cmd, label in crawl_cmds:
        ctx.check_cancel()
        block = await _run_optional(ctx, cmd, label)
        if block:
            parts.append(block)
            for u in _extract_urls(block):
                if scope.is_in_scope(u):
                    live_urls.append(u)
                if u.endswith(".js") or ".js?" in u:
                    js_files.append(u)

    if not live_urls:
        live_urls = [f"https://{root}", f"http://{root}"]

    safe_urls = scope.filter_urls(list(dict.fromkeys(live_urls)))
    unique_js = list(dict.fromkeys(js_files))[:50]
    unique_subs = sorted(subdomains)[:200]

    for u in safe_urls:
        p = urlparse(u)
        path = p.path or "/"
        if path != "/":
            endpoints.append(f"{p.scheme}://{p.netloc}{path}")

    recon = ReconResult(
        target=root,
        subdomains=unique_subs,
        live_urls=safe_urls[:100],
        js_files=unique_js,
        endpoints=list(dict.fromkeys(endpoints))[:200],
        raw_output="\n\n".join(parts),
    )

    save_recon(ctx.user_id, recon)

    return AgentResult(agent_name=name, raw_output=recon.raw_output), recon
