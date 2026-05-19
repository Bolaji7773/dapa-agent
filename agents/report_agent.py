"""Report generator — Immunefi / Code4rena / HackerOne format."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

from agents.base import AgentFinding, AgentResult, HuntContext
from ai_client import ask_simple

log = logging.getLogger("dapa.report")

REPORT_PROMPT = """You are DAPA report_agent. Format findings for bug bounty submission.
For each finding use EXACTLY this structure:

## [SEVERITY] Title

**Summary**
One paragraph plain English.

**Vulnerability Details**
- Root cause
- Affected code location
- Attack vector

**Impact**
- What attacker gains
- Estimated fund loss if applicable

**Proof of Concept**
```language
runnable code
```

**Recommended Fix**
Specific code change.

**References**
- OWASP category for web issues
- SWC Registry ID for smart contract issues (https://swcregistry.io)

If you cannot improve the draft, return the draft unchanged.
Only include validated findings. No placeholders."""


def format_finding_block(f: AgentFinding) -> str:
    sev = f.severity.upper()
    poc_block = f.poc or f"See raw tool output:\n{f.raw_output[:800]}"
    location = f.raw_output.splitlines()[0].strip() if f.raw_output else f.description.splitlines()[0].strip()
    return f"""## [{sev}] {f.title}

**Summary**
{f.description[:500]}

**Vulnerability Details**
- Source: {f.source_agent}
- Location: {location}
- Confidence: {f.confidence}/10
{f.description}

**Impact**
See description above.

**Proof of Concept**
```
{poc_block[:2000]}
```

**Recommended Fix**
Review and patch the affected component.

**References**
{f.references or 'OWASP / SWC as applicable'}
"""


def _is_valid_report(report: str) -> bool:
    return bool(report and "## [" in report and "**Summary**" in report)


async def run(ctx: HuntContext, findings: list[AgentFinding]) -> AgentResult:
    name = "report_agent"
    ctx.active_agents.append(name)

    if not findings:
        digest = (ctx.hunt_stats or {}).get("audit_digest", "")
        candidates = (ctx.hunt_stats or {}).get("candidates", 0)
        discarded = (ctx.hunt_stats or {}).get("discarded", 0)
        if digest:
            body = (
                f"{digest}\n\n"
                f"_{candidates} raw candidate(s) from tools/AI; "
                f"{discarded} filtered out by validator/judge "
                f"(need confidence ≥ {7})._"
            )
        else:
            body = (
                "No validated findings.\n\n"
                "The hunt may still have run Slither/Semgrep — check monitor bot output. "
                "Ensure the repo has `.sol` files and `ETHERSCAN_API_KEY` for address-only hunts."
            )
        return AgentResult(agent_name=name, raw_output=body)

    blocks = [format_finding_block(f) for f in findings]
    draft = "\n\n---\n\n".join(blocks)
    prompt_body = f"{REPORT_PROMPT}\n\nTARGET: {ctx.target}\n\nDRAFT:\n{draft[:10000]}"

    enhanced = await ask_simple(ctx.user_id, prompt_body)
    if enhanced and len(enhanced) > 200 and _is_valid_report(enhanced):
        report = enhanced
    else:
        report = draft
    header = f"# DAPA Security Report\n**Target:** {ctx.target}\n**Findings:** {len(findings)}\n\n"
    full = header + report
    return AgentResult(agent_name=name, raw_output=full)


def write_report_file(content: str, target: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in target)[:40]
    path = Path(tempfile.gettempdir()) / f"dapa_report_{safe}.md"
    path.write_text(content, encoding="utf-8")
    return path
