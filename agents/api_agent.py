"""API endpoint discovery — ffuf, GraphQL, katana JS crawl."""

from __future__ import annotations

import logging
import re
import shlex
from urllib.parse import urljoin, urlparse

from agents.base import AgentFinding, AgentResult, HuntContext
from asset_inventory import add_endpoints
from tool_runner import verified_run
from wordlist_utils import ensure_api_wordlist

log = logging.getLogger("dapa.api")

FFUF_LINE_RE = re.compile(
    r"(?P<url>\S+)\s+\[(?P<status>STATUS|status):\d+\]",
    re.IGNORECASE,
)

API_PROBES = [
    "/api",
    "/v1",
    "/v2",
    "/graphql",
    "/swagger.json",
    "/openapi.json",
    "/openapi.yaml",
    "/swagger-ui/",
    "/api-docs",
    "/redoc",
    "/health",
    "/status",
]


def parse_ffuf_output(output: str) -> list[str]:
    """Extract discovered paths/URLs from ffuf text output."""
    endpoints: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = FFUF_LINE_RE.search(line)
        if m:
            url = m.group("url")
        else:
            tokens = line.split()
            if not tokens:
                continue
            url = tokens[0]
        if url.endswith("/FUZZ"):
            url = url[: -len("/FUZZ")]
        if url not in seen:
            seen.add(url)
            endpoints.append(url)
    return endpoints[:200]


def _normalize_base(base_url: str) -> str:
    u = (base_url or "").strip()
    if not u:
        return ""
    if not u.startswith("http"):
        u = f"https://{u}"
    return u.rstrip("/")


def _probe_api_path(base: str, path: str) -> str:
    return urljoin(base + "/", path.lstrip("/"))


def _parse_probe_output(url: str, output: str) -> tuple[bool, str]:
    lower = (output or "").lower()
    if "application/json" in lower or "swagger" in lower or "openapi" in lower:
        return True, f"{url} responsive with JSON/API docs"
    if "graphql" in lower and ("__schema" in lower or "data" in lower):
        return True, f"{url} appears to be a GraphQL endpoint"
    if lower.startswith('{"query"') or lower.startswith('{"data"'):
        return True, f"{url} returned JSON body"
    return False, ""


def _extract_api_paths_from_katana(output: str, base: str) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for line in (output or "").splitlines():
        line = line.strip()
        if not line:
            continue
        entry = line.split()[0]
        if entry.startswith("http") and base in entry:
            entry = entry[len(base) :] or "/"
        if entry.startswith("/") and entry not in seen:
            seen.add(entry)
            paths.append(entry)
    return paths[:50]


async def discover_apis(
    base_url: str,
    *,
    user_id: int | None = None,
) -> dict:
    """Run ffuf, GraphQL probe, and katana against base URL."""
    base = _normalize_base(base_url)
    if not base:
        return {
            "endpoints": [],
            "graphql": False,
            "js_endpoints": [],
            "api_docs": [],
        }

    wl = ensure_api_wordlist()
    endpoints: list[str] = []
    graphql_open = False
    js_lines: list[str] = []
    api_docs: list[str] = []

    ffuf_cmd = (
        f"ffuf -u {shlex.quote(base + '/FUZZ')} "
        f"-w {shlex.quote(wl)} "
        f"-mc 200,201,301,401,403 -silent"
    )
    ffuf_result = await verified_run(ffuf_cmd, user_id=user_id, timeout=180)
    if ffuf_result.get("ran") and ffuf_result.get("output"):
        endpoints = [p for p in parse_ffuf_output(ffuf_result["output"]) if p]

    for probe in API_PROBES:
        url = _probe_api_path(base, probe)
        cmd = f"curl -sSL -m 15 -D - {shlex.quote(url)} | head -c 12000"
        probe_result = await verified_run(cmd, user_id=user_id, timeout=20)
        content = (probe_result.get("output") or "")
        okay, reason = _parse_probe_output(url, content)
        if okay:
            api_docs.append(f"{probe}: {reason}")
            if url not in endpoints:
                endpoints.append(url)

    graphql_cmd = (
        f"curl -s -X POST {shlex.quote(base + '/graphql')} "
        f"-H 'Content-Type: application/json' "
        f"-d '{{\"query\":\"{{__schema{{types{{name}}}}}}\"}}'"
    )
    graphql_result = await verified_run(graphql_cmd, user_id=user_id, timeout=60)
    gql_out = (graphql_result.get("output") or "").lower()
    graphql_open = graphql_result.get("ran") and (
        "graphql" in gql_out or "__schema" in gql_out or "data" in gql_out
    )
    if graphql_open:
        graphql_url = base + "/graphql"
        if graphql_url not in endpoints:
            endpoints.append(graphql_url)

    katana_cmd = f"katana -u {shlex.quote(base)} -jc -silent"
    katana_result = await verified_run(katana_cmd, user_id=user_id, timeout=120)
    if katana_result.get("ran") and katana_result.get("output"):
        js_lines = [
            ln.strip() for ln in katana_result["output"].splitlines()
            if ln.strip()
        ][:100]
        extra_paths = _extract_api_paths_from_katana(katana_result.get("output", ""), base)
        for path in extra_paths:
            if path and path not in endpoints:
                endpoints.append(path)

    if endpoints and user_id is not None:
        add_endpoints(user_id, endpoints)

    return {
        "endpoints": endpoints,
        "graphql": graphql_open,
        "js_endpoints": js_lines,
        "api_docs": api_docs,
        "ffuf_raw": (ffuf_result.get("output") or "")[:2000],
        "graphql_raw": (graphql_result.get("output") or "")[:500],
    }


def _findings_from_discovery(base: str, data: dict) -> list[AgentFinding]:
    findings: list[AgentFinding] = []
    if data.get("graphql"):
        findings.append(
            AgentFinding(
                title=f"GraphQL endpoint on {urlparse(base).netloc}",
                severity="MEDIUM",
                description="GraphQL introspection or schema response detected at /graphql",
                source_agent="api_agent",
                raw_output=data.get("graphql_raw", "")[:1000],
                references="OWASP API Security — GraphQL",
            )
        )
    for ep in data.get("api_docs", [])[:5]:
        findings.append(
            AgentFinding(
                title=f"API documentation endpoint: {ep[:80]}",
                severity="MEDIUM",
                description=f"Exposed API documentation or schema probe detected: {ep}",
                source_agent="api_agent",
                raw_output=ep,
                references="OWASP API Security — OpenAPI/Swagger exposure",
            )
        )
    for ep in data.get("endpoints", [])[:10]:
        findings.append(
            AgentFinding(
                title=f"API path discovered: {ep[:80]}",
                severity="LOW",
                description=f"API endpoint discovered during automated enumeration on {base}",
                source_agent="api_agent",
                raw_output=ep,
            )
        )
    return findings


async def run(ctx: HuntContext, base_url: str | None = None) -> AgentResult:
    ctx.check_cancel()
    name = "api_agent"
    ctx.active_agents.append(name)
    await ctx.notify("🔌 API agent: discovering endpoints…")

    base = _normalize_base(base_url or ctx.target)
    if not base.startswith("http"):
        base = f"https://{base}"

    data = await discover_apis(base, user_id=ctx.user_id)
    findings = _findings_from_discovery(base, data)

    parts = [
        f"Base: {base}",
        f"discovered endpoints: {len(data.get('endpoints', []))}",
        f"graphql: {data.get('graphql')}",
        f"katana lines: {len(data.get('js_endpoints', []))}",
        f"api docs probes: {len(data.get('api_docs', []))}",
    ]
    if data.get("ffuf_raw"):
        parts.append(f"ffuf output:\n{data['ffuf_raw'][:1500]}")
    if data.get("api_docs"):
        parts.append("api docs:\n" + "\n".join(data["api_docs"][:20]))
    if data.get("js_endpoints"):
        parts.append("katana sample:\n" + "\n".join(data["js_endpoints"][:20]))

    return AgentResult(
        agent_name=name,
        findings=findings,
        raw_output="\n\n".join(parts),
    )
