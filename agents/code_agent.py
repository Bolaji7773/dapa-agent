"""Code audit specialist — GitHub / local repo static analysis."""

from __future__ import annotations

import logging
import os
import re
import shutil
import shlex
from pathlib import Path

from agents.base import AgentFinding, AgentResult, HuntContext
from path_utils import slither_path
from repo_audit import audit_cloned_repo
from repo_manager import ensure_repo_for_hunt
from tool_runner import run_solidity_audit_pipeline, verified_run

log = logging.getLogger("dapa.code")


def _tool_installed(name: str) -> bool:
    return shutil.which(name) is not None


def _scan_for_secret_patterns(repo_path: str) -> list[str]:
    patterns = [
        re.compile(r"(?i)(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{8,})['\"]"),
        re.compile(r"(?i)aws_access_key_id\s*[:=]\s*['\"][A-Z0-9]{16}['\"]"),
        re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    ]
    hits: list[str] = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "venv", "env", ".venv"}]
        for filename in files:
            if filename.lower().endswith((
                ".png", ".jpg", ".jpeg", ".gif", ".exe", ".dll", ".so", ".pyc",
            )):
                continue
            path = os.path.join(root, filename)
            try:
                text = Path(path).read_text(errors="ignore")
            except OSError:
                continue
            for pattern in patterns:
                for match in pattern.finditer(text):
                    relpath = os.path.relpath(path, repo_path)
                    hit = f"{relpath}: {match.group(0)}"
                    if hit not in hits:
                        hits.append(hit)
                        if len(hits) >= 25:
                            return hits
    return hits


async def run(ctx: HuntContext) -> AgentResult:
    ctx.check_cancel()
    name = "code_agent"
    ctx.active_agents.append(name)
    await ctx.notify("📦 Code agent: static analysis on repository…")

    repo_path = ctx.local_path
    parts: list[str] = []
    findings: list[AgentFinding] = []

    if not repo_path or not os.path.isdir(repo_path):
        repo_path, msg = await ensure_repo_for_hunt(
            user_id,
            ctx.github_url or (ctx.target if ctx.hunt_type == "repo" else None),
            ctx.local_path,
        )
        parts.append(msg)
        if not repo_path:
            return AgentResult(agent_name=name, error=msg, raw_output=msg)
        ctx.local_path = repo_path

    if not repo_path or not os.path.isdir(repo_path):
        return AgentResult(agent_name=name, error="No repository path available")

    audit_report = await audit_cloned_repo(repo_path, user_id=ctx.user_id)
    parts.append(audit_report)

    configs = [
        "p/ci",
        "p/security-audit",
        "p/secrets",
        "p/owasp-top-ten",
    ]
    if _tool_installed("semgrep"):
        for cfg in configs:
            ctx.check_cancel()
            cmd = f"semgrep --config {cfg} {repo_path} --quiet"
            r = await verified_run(cmd, user_id=ctx.user_id, timeout=180)
            if r.get("ran") and r.get("output"):
                parts.append(f"$ {cmd}\n{r['output'][:1500]}")
                for line in r["output"].splitlines():
                    if "finding" in line.lower() or "ruleid" in line.lower():
                        findings.append(
                            AgentFinding(
                                title=line[:100],
                                severity="MEDIUM",
                                description=line,
                                source_agent="code_agent",
                                references=f"Semgrep {cfg}",
                            )
                        )
    else:
        parts.append("[semgrep] skipped — binary not installed")

    if os.path.isfile(os.path.join(repo_path, "foundry.toml")):
        parts.append(await run_solidity_audit_pipeline(repo_path, stream=True))

    ctx.check_cancel()
    if _tool_installed("gitleaks"):
        gitleaks_cmd = (
            f"gitleaks detect --source {shlex.quote(repo_path)} "
            f"--report-format json --no-git"
        )
        gitleaks_r = await verified_run(gitleaks_cmd, user_id=ctx.user_id, timeout=180)
        if gitleaks_r.get("ran") and gitleaks_r.get("output"):
            parts.append(f"$ {gitleaks_cmd}\n{gitleaks_r['output'][:2000]}")
            if "secret" in gitleaks_r["output"].lower() or "finding" in gitleaks_r["output"].lower():
                findings.append(
                    AgentFinding(
                        title="Secrets detected (gitleaks)",
                        severity="HIGH",
                        description=gitleaks_r["output"][:1500],
                        source_agent="code_agent",
                        references="CWE-798 — hard-coded credentials",
                    )
                )
        elif gitleaks_r.get("error"):
            parts.append(f"[gitleaks] {gitleaks_r['error'][:300]}")
    else:
        parts.append("[gitleaks] skipped — binary not installed")
        secret_hits = _scan_for_secret_patterns(repo_path)
        if secret_hits:
            parts.append("[secret-scan] basic pattern scan found potential credentials")
            findings.append(
                AgentFinding(
                    title="Possible hard-coded secrets",
                    severity="HIGH",
                    description="Potential hard-coded secrets were found in repository files.",
                    source_agent="code_agent",
                    raw_output="\n".join(secret_hits)[:1500],
                    references="CWE-798 — hard-coded credentials",
                )
            )

    ctx.check_cancel()
    if _tool_installed("trivy"):
        trivy_cmd = (
            f"trivy fs {shlex.quote(repo_path)} --security-checks vuln "
            f"--format json"
        )
        trivy_r = await verified_run(trivy_cmd, user_id=ctx.user_id, timeout=300)
        if trivy_r.get("ran") and trivy_r.get("output"):
            parts.append(f"$ {trivy_cmd}\n{trivy_r['output'][:2000]}")
            if "VulnerabilityID" in trivy_r["output"] or "CVE-" in trivy_r["output"]:
                findings.append(
                    AgentFinding(
                        title="Vulnerable dependencies (trivy)",
                        severity="HIGH",
                        description=trivy_r["output"][:1500],
                        source_agent="code_agent",
                        references="OWASP A06:2021 Vulnerable Components",
                    )
                )
        elif trivy_r.get("error"):
            parts.append(f"[trivy] {trivy_r['error'][:300]}")
    else:
        parts.append("[trivy] skipped — binary not installed")

    return AgentResult(
        agent_name=name,
        findings=findings[:25],
        raw_output="\n\n".join(parts),
    )
