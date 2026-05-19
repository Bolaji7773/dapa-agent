"""Web specialist — nuclei, ffuf, sqlmap, playwright browser testing."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from urllib.parse import urlparse

from agents.base import AgentFinding, AgentResult, HuntContext, ReconResult
from asset_inventory import add_endpoints
from tool_runner import verified_run

log = logging.getLogger("dapa.web")

MAX_URLS = int(os.getenv("WEB_AGENT_MAX_URLS", "50"))
MAX_CONCURRENT_TESTS = int(os.getenv("WEB_AGENT_CONCURRENCY", "4"))

NUCLEI_TEMPLATES = os.path.expanduser(
    os.getenv("NUCLEI_TEMPLATES_DIR", "~/nuclei-templates/"),
)

WORDLIST = os.getenv(
    "FFUF_WORDLIST",
    "/usr/share/wordlists/dirb/common.txt",
)
AGENT_WORDLIST = Path(__file__).resolve().parent.parent / "data" / "common_paths.txt"


def _nuclei_templates_flag() -> str:
    """Full nuclei template library path."""
    path = NUCLEI_TEMPLATES
    if os.path.isdir(path):
        return path if path.endswith("/") else f"{path}/"
    fallback = os.path.expanduser("~/.local/share/nuclei/templates/")
    if os.path.isdir(fallback):
        return fallback if fallback.endswith("/") else f"{fallback}/"
    return path


def _wordlist_path() -> str:
    if os.path.isfile(WORDLIST):
        return WORDLIST
    if AGENT_WORDLIST.is_file():
        return str(AGENT_WORDLIST)
    return str(AGENT_WORDLIST)


def _normalize_test_url(url: str) -> str:
    if not url.startswith("http"):
        return f"https://{url.lstrip('/')}"
    return url


def _has_query_params(url: str) -> bool:
    return bool(urlparse(url).query)


async def browser_test(url: str) -> dict:
    """Playwright headless crawl — forms, links, network requests."""
    from playwright.async_api import async_playwright

    requests: list[str] = []
    forms_count = 0
    links: list[str] = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()

        def _on_request(req) -> None:
            if len(requests) < 50:
                requests.append(req.url)

        page.on("request", _on_request)
        try:
            await page.goto(url, timeout=30000, wait_until="domcontentloaded")
            await page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass

        forms = await page.query_selector_all("form")
        forms_count = len(forms)
        try:
            links = await page.eval_on_selector_all(
                "a[href]",
                "els => els.map(el => el.href)",
            )
        except Exception:
            links = []

        await browser.close()

    return {
        "requests": requests[:50],
        "forms": forms_count,
        "links": (links or [])[:50],
    }


def _parse_nuclei_findings(output: str, url: str) -> list[AgentFinding]:
    findings: list[AgentFinding] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or "[" not in line:
            continue
        sev = "MEDIUM"
        upper = line.upper()
        if "CRITICAL" in upper:
            sev = "CRITICAL"
        elif "HIGH" in upper:
            sev = "HIGH"
        elif "LOW" in upper:
            sev = "LOW"
        findings.append(
            AgentFinding(
                title=line[:120],
                severity=sev,
                description=f"Nuclei hit on {url}: {line}",
                source_agent="web_agent",
                raw_output=line,
                references="OWASP Top 10 — see nuclei template tags",
            )
        )
    return findings[:15]


async def _test_endpoint(ctx: HuntContext, url: str, endpoints: set[str]) -> tuple[str, list[AgentFinding]]:
    ctx.check_cancel()
    parts: list[str] = []
    findings: list[AgentFinding] = []
    wl = _wordlist_path()

    safe_url = _normalize_test_url(url)
    templates = _nuclei_templates_flag()
    nuclei_cmd = (
        f"nuclei -u {safe_url} -t {templates} -silent -timeout 30"
    )
    r = await verified_run(nuclei_cmd, user_id=ctx.user_id, timeout=300)
    if r.get("ran") and r.get("output"):
        parts.append(f"$ {nuclei_cmd}\n{r['output'][:2000]}")
        findings.extend(_parse_nuclei_findings(r["output"], safe_url))

    ffuf_target = safe_url.rstrip("/") + "/FUZZ"
    ffuf_cmd = (
        f"ffuf -u {ffuf_target} -w {wl} -mc 200,301,302,403 -t 40 -timeout 10 -s"
    )
    r = await verified_run(ffuf_cmd, user_id=ctx.user_id, timeout=180)
    if r.get("ran") and r.get("output"):
        parts.append(f"$ {ffuf_cmd}\n{r['output'][:2000]}")

    if _has_query_params(safe_url):
        sqlmap_cmd = (
            f"sqlmap -u {safe_url} --batch --level 1 --risk 1 "
            f"--output-dir /tmp/sqlmap-out-{ctx.user_id} --flush-session"
        )
        r = await verified_run(sqlmap_cmd, user_id=ctx.user_id, timeout=300)
        if r.get("ran"):
            out = r.get("output") or r.get("error") or ""
            parts.append(f"$ sqlmap\n{out[:2000]}")
            if "is vulnerable" in out.lower() or "injectable" in out.lower():
                findings.append(
                    AgentFinding(
                        title=f"Possible SQLi on {safe_url}",
                        severity="HIGH",
                        description=out[:1500],
                        source_agent="web_agent",
                        references="OWASP A03:2021 Injection",
                    )
                )
    else:
        parts.append("[sqlmap skip] no query parameters found")

    try:
        browser = await browser_test(safe_url)
        parts.append(f"[playwright] {browser}")
        if browser.get("forms", 0) > 0:
            findings.append(
                AgentFinding(
                    title=f"Forms discovered on {safe_url}",
                    severity="LOW",
                    description=f"Playwright found {browser['forms']} forms, "
                    f"{len(browser.get('links', []))} links",
                    source_agent="web_agent",
                    raw_output=str(browser)[:1000],
                    references="OWASP A05:2021 Security Misconfiguration",
                )
            )
        for req in browser.get("requests", []):
            if req.startswith("http") and urlparse(req).netloc == urlparse(safe_url).netloc:
                endpoints.add(req)
    except Exception as exc:
        parts.append(f"[playwright skip] {exc}")

    return "\n\n".join(parts), findings


async def _run_test_endpoints(
    ctx: HuntContext,
    urls: list[str],
    endpoints: set[str],
) -> tuple[list[str], list[AgentFinding]]:
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_TESTS)

    async def _run(url: str) -> tuple[str, list[AgentFinding]]:
        async with semaphore:
            return await _test_endpoint(ctx, url, endpoints)

    tasks = [asyncio.create_task(_run(url)) for url in urls]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    parts: list[str] = []
    findings: list[AgentFinding] = []
    for result in results:
        if isinstance(result, Exception):
            parts.append(f"[web_agent error] {result}")
            continue
        block, found = result
        parts.append(block)
        findings.extend(found)

    return parts, findings


async def run(ctx: HuntContext, recon: ReconResult | None = None) -> AgentResult:
    ctx.check_cancel()
    name = "web_agent"
    ctx.active_agents.append(name)
    await ctx.notify("🌐 Web agent: testing live endpoints…")

    urls = (recon.live_urls if recon else []) or [f"https://{ctx.target}"]
    urls = urls[:MAX_URLS]

    endpoints: set[str] = set()
    all_parts, all_findings = await _run_test_endpoints(ctx, urls, endpoints)

    if endpoints:
        add_endpoints(ctx.user_id, sorted(endpoints))
        all_parts.append(f"[web_agent] discovered {len(endpoints)} browser endpoints")

    return AgentResult(
        agent_name=name,
        findings=all_findings,
        raw_output="\n\n".join(all_parts),
    )
