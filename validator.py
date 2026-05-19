"""
Internal validation terminal — no finding reaches the user without passing all checks.
Confidence threshold: 7/10 (below → debug/monitor only).
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ai_client import ai_chat, ask_simple
from session import get_user_session
from tool_runner import run_shell

log = logging.getLogger("dapa.validator")

ETH_RPC_URL = os.getenv("ETH_RPC_URL", "https://eth-mainnet.public.blastapi.io")
BSC_RPC_URL = os.getenv("BSC_RPC_URL", "https://bsc-dataseed.binance.org")
CONFIDENCE_THRESHOLD = int(os.getenv("FINDING_CONFIDENCE_MIN", "7"))
JUDGE_MIN_CONFIDENCE = int(os.getenv("JUDGE_CONFIDENCE_MIN", "7"))

JUDGE_SYSTEM = (
    "You are a strict senior smart contract security judge. "
    "Respond with valid JSON only — no markdown fences, no extra text."
)

# CHECK 1 — known false positive patterns (silent discard → debug only)
FALSE_POSITIVE_PATTERNS = [
    re.compile(r"only\s+through\s+proxy", re.I),
    re.compile(r"proxy\s+contract.*admin\s*\(\)\s*revert", re.I),
    re.compile(r"admin\s*\(\)\s*reverts?\s*=\s*expected", re.I),
    re.compile(r"setadmin.*false\s*positive", re.I),
    re.compile(r"known\s+protocol\s+admin\s+function", re.I),
    re.compile(r"the\s+graph.*admin", re.I),
    re.compile(r"uniswap.*onlyowner", re.I),
    re.compile(r"aave.*onlyowner", re.I),
    re.compile(r"compound.*onlyowner", re.I),
]

# CHECK 3 / 4 — known protocol addresses (lowercase)
KNOWN_PROTOCOLS: dict[str, str] = {
    # The Graph
    "0x6f14c0205b97230b226b8606dc39a2a1ad30c729": "The Graph",
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "The Graph (proxy)",
    # Uniswap V3 factory/router samples
    "0x1f98431a8ad98523631ee4a59f267346ea31f984": "Uniswap V3 Factory",
    "0x68b3465833fb8a99babac4b72c25f4a86122a88": "Uniswap V3 Router",
    # Aave V3 pool
    "0x87870bca3f3fd6335c3f4ce8391d69350d4a4e1": "Aave V3 Pool",
    # Compound
    "0xc3d688b667034de537168b34cacfefcbccbfca0": "Compound V3",
    # Chainlink aggregator
    "0x5f4ec3df0cbd7ebcf9ed504817546fd9f134fa3": "Chainlink ETH/USD",
}

# Quality filter — NEVER report (junk)
JUNK_PATTERNS = [
    re.compile(r"missing\s+event", re.I),
    re.compile(r"view\s+function.*event", re.I),
    re.compile(r"floating\s+pragma", re.I),
    re.compile(r"solidity\s+version.*floating", re.I),
    re.compile(r"missing\s+zero\s+address\s+check", re.I),
    re.compile(r"zero\s+address.*(?!fund|loss|drain|steal)", re.I),
    re.compile(r"gas\s+optim", re.I),
    re.compile(r"informational", re.I),
    re.compile(r"\blow\s+severity\b", re.I),
    re.compile(r"admin\s+already\s+compromised", re.I),
    re.compile(r"requires\s+admin\s+key", re.I),
    re.compile(r"owner\s+only.*informational", re.I),
    re.compile(r"naming\s+convention", re.I),
    re.compile(r"code\s+quality", re.I),
]

# ALWAYS prioritize (boost confidence)
PRIORITY_PATTERNS = [
    (re.compile(r"reentranc", re.I), 2),
    (re.compile(r"fund\s+loss|drain|steal\s+funds", re.I), 2),
    (re.compile(r"access\s+control\s+bypass", re.I), 2),
    (re.compile(r"unauthori[sz]ed", re.I), 1),
    (re.compile(r"logic\s+error|wrong\s+calculat", re.I), 2),
    (re.compile(r"flash\s+loan", re.I), 2),
    (re.compile(r"uninitialized\s+proxy", re.I), 2),
    (re.compile(r"price\s+manipulat", re.I), 2),
    (re.compile(r"privilege\s+escalat", re.I), 2),
    (re.compile(r"\bcritical\b", re.I), 1),
    (re.compile(r"\bhigh\b.*severity", re.I), 1),
]

WEB_EVIDENCE_PATTERNS = [
    (re.compile(r"\bNuclei hit on\b", re.I), 2, "nuclei detection"),
    (re.compile(r"\bPossible SQLi on\b", re.I), 3, "sqlmap confirmed injectable parameter"),
    (re.compile(r"\bsqlmap\b.*\b(vulnerable|injectable)\b", re.I), 3, "sqlmap evidence"),
    (re.compile(r"\bnuclei\b.*\b(critical|high|vulnerability|exposed)\b", re.I), 2, "nuclei evidence"),
    (re.compile(r"\bXSS\b|\bcross[- ]site scripting\b", re.I), 1, "xss evidence"),
    (re.compile(r"\bSSRF\b|\bserver[- ]side request forgery\b", re.I), 1, "ssrf evidence"),
]

SELECTOR_RE = re.compile(r"0x[a-fA-F0-9]{8}")
SOL_FUNCTION_RE = re.compile(r"\bfunction\s+(\w+)", re.IGNORECASE)
NAMED_FUNC_RE = re.compile(
    r"(?:vulnerable\s+)?(?:function|method)\s+`?(\w+)`?\s*\(",
    re.IGNORECASE,
)
BACKTICK_FUNC_RE = re.compile(r"`(\w+)\s*\(`")


class FindingDeduplicator:
    """Drop duplicate findings within a single hunt session."""

    def __init__(self) -> None:
        self.seen: set[str] = set()

    def is_duplicate(self, finding: dict) -> bool:
        fingerprint = (
            finding.get("title", "")[:50]
            + finding.get("location", "")[:50]
        ).lower().strip()
        if not fingerprint:
            return False
        if fingerprint in self.seen:
            return True
        self.seen.add(fingerprint)
        return False

    def reset(self) -> None:
        self.seen.clear()


_hunt_deduplicators: dict[int, FindingDeduplicator] = {}


def get_deduplicator(user_id: int) -> FindingDeduplicator:
    if user_id not in _hunt_deduplicators:
        _hunt_deduplicators[user_id] = FindingDeduplicator()
    return _hunt_deduplicators[user_id]


def reset_deduplicator(user_id: int) -> None:
    _hunt_deduplicators.pop(user_id, None)


def finding_to_dedup_dict(title: str, description: str, *, location: str = "") -> dict:
    return {
        "title": title,
        "location": location or description[:50],
    }


@dataclass
class ValidatedFinding:
    title: str
    description: str
    confidence: int
    discarded: bool = False
    discard_reason: str = ""
    protocol_warning: str = ""
    on_chain_note: str = ""
    checks_run: list[str] = field(default_factory=list)

    def to_report_block(self) -> str:
        lines = [f"### {self.title} (confidence {self.confidence}/10)"]
        if self.protocol_warning:
            lines.append(f"⚠️ {self.protocol_warning}")
        lines.append(self.description[:2000])
        if self.on_chain_note:
            lines.append(f"_On-chain: {self.on_chain_note}_")
        return "\n".join(lines)


def _parse_finding(raw: str) -> tuple[str, str]:
    text = (raw or "").strip()
    if not text:
        return "Untitled finding", ""
    lines = text.splitlines()
    title = lines[0][:120]
    if len(title) > 80:
        title = title[:77] + "..."
    return title, text


def _is_false_positive(text: str) -> str | None:
    for pat in FALSE_POSITIVE_PATTERNS:
        if pat.search(text):
            return f"Known false positive pattern: {pat.pattern[:40]}"
    return None


def _is_junk(text: str) -> str | None:
    lower = text.lower()
    high_value = any(
        k in lower
        for k in (
            "reentrancy", "reentranc", "critical", "high severity",
            "flash loan", "uninitialized proxy", "access control bypass",
            "privilege escalat", "fund loss", "drain",
        )
    )
    if high_value:
        if "informational" in lower and "critical" not in lower and "high" not in lower:
            return "Informational/low severity — not reported unless chained to critical"
        return None
    for pat in JUNK_PATTERNS:
        if pat.search(text):
            return f"Junk filter: matched `{pat.pattern[:50]}`"
    return None


def _protocol_penalty(address: str | None, text: str) -> tuple[int, str]:
    if not address:
        return 0, ""
    addr = address.lower()
    name = KNOWN_PROTOCOLS.get(addr)
    if name:
        return 3, f"Known protocol ({name}) — confidence reduced by 3"
    for known_addr, pname in KNOWN_PROTOCOLS.items():
        if known_addr in text.lower():
            return 3, f"Reference to known protocol {pname} — confidence reduced by 3"
    return 0, ""


async def _ai_confidence_score(title: str, description: str, user_id: int) -> int:
    prompt = (
        f"Rate this security finding confidence from 1 to 10.\n"
        f"1 = almost certainly false positive\n"
        f"10 = confirmed exploitable with clear attack path\n\n"
        f"TITLE: {title}\n\n"
        f"FINDING:\n{description[:2500]}\n\n"
        f"Reply with ONLY a single integer 1-10, nothing else."
    )
    try:
        raw = await ask_simple(user_id, prompt)
        m = re.search(r"\b(10|[1-9])\b", raw or "")
        if m:
            return max(1, min(10, int(m.group(1))))
    except Exception as exc:
        log.warning("AI confidence scoring failed: %s", exc)
    return 5


async def _verify_on_chain(
    contract_address: str | None,
    description: str,
    rpc_url: str,
) -> tuple[int, str]:
    """
    Try cast call with first selector in text.
    Returns (confidence_delta, note). +1 success, -2 revert, 0 skip.
    """
    if not contract_address or not contract_address.startswith("0x"):
        return 0, "no contract for on-chain check"

    selectors = SELECTOR_RE.findall(description)
    if not selectors:
        return 0, "no selector found for cast call"

    selector = selectors[0]
    cmd = f"cast call {_q(contract_address)} {selector} --rpc-url {_q(rpc_url)}"
    result = await run_shell(cmd, timeout=30)
    out = (result.get("output") or "") + (result.get("error") or "")
    code = result.get("exit_code", 1)

    if code == 0 and out and "error" not in out.lower()[:80]:
        return 1, f"cast call {selector} succeeded — attack path may be reachable"
    if "revert" in out.lower() or code != 0:
        return -2, f"cast call {selector} reverted — likely false positive"
    return 0, "cast call inconclusive"


def _q(value: str) -> str:
    import shlex
    return shlex.quote(str(value))


def _extract_function_names(text: str) -> list[str]:
    """Function names explicitly cited in a finding."""
    names: set[str] = set()
    for pattern in (SOL_FUNCTION_RE, NAMED_FUNC_RE, BACKTICK_FUNC_RE):
        for m in pattern.finditer(text):
            names.add(m.group(1))
    return list(names)


def _web_evidence_boost(text: str) -> tuple[int, str]:
    """Boost confidence for deterministic web tool evidence."""
    for pat, boost, reason in WEB_EVIDENCE_PATTERNS:
        if pat.search(text or ""):
            return boost, reason
    return 0, ""


def _function_in_repo_sources(name: str, corpus: str) -> bool:
    if not corpus or not name:
        return True
    patterns = (
        f"function {name}(",
        f"function {name} (",
        f"function {name}\n",
        f"function {name} {{",
    )
    return any(p in corpus for p in patterns)


def _parse_judge_json(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


async def judge_finding(
    finding: str,
    code_context: str,
    *,
    user_id: int = 0,
) -> dict[str, Any]:
    """
    Second-opinion judge (The Judge pattern).
    Returns verdict dict: verdict, confidence, reason, severity.
    """
    default = {
        "verdict": "FALSE_POSITIVE",
        "confidence": 1,
        "reason": "Judge could not evaluate",
        "severity": "None",
    }

    judge_prompt = f"""
You are a senior smart contract security judge.

A junior auditor reported this finding:
{finding[:3500]}

Relevant code:
{(code_context or "(no source corpus in session)")[:6000]}

Your job: decide if this is VALID or FALSE_POSITIVE.

Rules:
- Be skeptical. Most AI findings are false positives.
- Only mark VALID if attack path is clear and complete
- Check: does the code actually do what the finding claims?
- Check: is there a modifier or check that prevents the attack?
- Check: is this a known safe pattern being misidentified?

Respond in JSON:
{{
  "verdict": "VALID" or "FALSE_POSITIVE",
  "confidence": 1-10,
  "reason": "one sentence explanation",
  "severity": "Critical/High/Medium/Low or None"
}}
""".strip()

    try:
        response, _usage = await ai_chat(
            messages=[{"role": "user", "content": judge_prompt}],
            system_prompt=JUDGE_SYSTEM,
            max_tokens=400,
            thinking=False,
        )
    except Exception as exc:
        log.warning("judge_finding AI failed: %s", exc)
        default["reason"] = f"Judge error: {exc}"
        return default

    parsed = _parse_judge_json(response or "")
    if not parsed:
        default["reason"] = "Judge returned unparseable JSON"
        return default

    verdict = str(parsed.get("verdict", "FALSE_POSITIVE")).upper().replace(" ", "_")
    if verdict not in ("VALID", "FALSE_POSITIVE"):
        if "VALID" in verdict and "FALSE" not in verdict:
            verdict = "VALID"
        else:
            verdict = "FALSE_POSITIVE"

    try:
        confidence = int(parsed.get("confidence", 1))
    except (TypeError, ValueError):
        confidence = 1
    confidence = max(1, min(10, confidence))

    return {
        "verdict": verdict,
        "confidence": confidence,
        "reason": str(parsed.get("reason", ""))[:500] or "No reason given",
        "severity": str(parsed.get("severity", "None"))[:40],
    }


def _code_context_for_user(user_id: int) -> str:
    session = get_user_session(user_id)
    return (session.get("repo_source_corpus") or "").strip()


def _verify_functions_in_cloned_repo(
    description: str,
    user_id: int,
) -> str | None:
    """
    If we have cloned repo source in session, every cited function must appear in it.
    Returns discard reason or None if OK / cannot verify.
    """
    session = get_user_session(user_id)
    corpus = (session.get("repo_source_corpus") or "").strip()
    if not corpus:
        return None

    names = _extract_function_names(description)
    if not names:
        return None

    missing = [n for n in names if not _function_in_repo_sources(n, corpus)]
    if missing:
        return (
            f"Function(s) not found in cloned repo sources: {', '.join(missing[:5])} "
            "(auto-reject — possible hallucination)"
        )
    return None


async def check(
    finding: str,
    contract_address: str | None = None,
    *,
    user_id: int = 0,
    chain: str = "eth",
) -> ValidatedFinding:
    """
    Run full validation pipeline on a potential finding.
  Returns ValidatedFinding with confidence 1-10; discarded=True if silent drop.
    """
    title, description = _parse_finding(finding)

    dedup = get_deduplicator(user_id)
    if dedup.is_duplicate(finding_to_dedup_dict(title, description)):
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=0,
            discarded=True,
            discard_reason="duplicate finding (deduplicator)",
            checks_run=["dedup:duplicate"],
        )

    checks: list[str] = []
    confidence = 8  # start optimistic for priority-class bugs
    discard_reason = ""
    protocol_warning = ""
    on_chain_note = ""

    # Junk filter first (quality gate)
    junk = _is_junk(description)
    if junk:
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=2,
            discarded=True,
            discard_reason=junk,
            checks_run=["junk_filter"],
        )

    # CHECK 1 — false positives
    fp = _is_false_positive(description)
    if fp:
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=1,
            discarded=True,
            discard_reason=fp,
            checks_run=["false_positive_list"],
        )
    checks.append("false_positive_list:pass")

    # Repo source gate — function must exist in cloned .sol files
    repo_fn = _verify_functions_in_cloned_repo(description, user_id)
    if repo_fn:
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=0,
            discarded=True,
            discard_reason=repo_fn,
            checks_run=["repo_function_check:fail"],
        )
    checks.append("repo_function_check:pass")

    # The Judge — before confidence scoring (kills false positives early)
    code_context = _code_context_for_user(user_id)
    judge = await judge_finding(description, code_context, user_id=user_id)
    verdict = judge.get("verdict", "FALSE_POSITIVE")
    judge_conf = int(judge.get("confidence", 1))
    judge_reason = judge.get("reason", "")

    if verdict != "VALID":
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=0,
            discarded=True,
            discard_reason=f"Judge: FALSE_POSITIVE — {judge_reason}",
            checks_run=checks + [f"judge:{verdict}:{judge_conf}"],
        )

    if judge_conf < JUDGE_MIN_CONFIDENCE:
        return ValidatedFinding(
            title=title,
            description=description,
            confidence=judge_conf,
            discarded=True,
            discard_reason=(
                f"Judge marked VALID but confidence {judge_conf}/10 "
                f"< {JUDGE_MIN_CONFIDENCE} — {judge_reason}"
            ),
            checks_run=checks + [f"judge:valid_low_conf:{judge_conf}"],
        )

    checks.append(f"judge:VALID:{judge_conf}")

    # Priority boost
    for pat, boost in PRIORITY_PATTERNS:
        if pat.search(description):
            confidence = min(10, confidence + boost)
    checks.append(f"priority_boost:base={confidence}")

    # Deterministic web evidence boost
    boost, evidence = _web_evidence_boost(description)
    if boost:
        confidence = min(10, confidence + boost)
        checks.append(f"web_evidence:+{boost}:{evidence}")
    else:
        checks.append("web_evidence:0")

    # CHECK 4 — known protocol
    penalty, pwarn = _protocol_penalty(contract_address, description)
    if penalty:
        confidence = max(1, confidence - penalty)
        protocol_warning = pwarn
    checks.append(f"protocol_check:-{penalty}")

    # CHECK 2 — AI confidence (blend with judge score)
    ai_score = await _ai_confidence_score(title, description, user_id)
    confidence = round((confidence + ai_score + judge_conf) / 3)
    checks.append(f"ai_score:{ai_score}")

    # CHECK 3 — on-chain cast
    rpc = BSC_RPC_URL if chain.lower() == "bsc" else ETH_RPC_URL
    delta, note = await _verify_on_chain(contract_address, description, rpc)
    confidence = max(1, min(10, confidence + delta))
    on_chain_note = note
    checks.append(f"on_chain:{delta}")

    discarded = confidence < CONFIDENCE_THRESHOLD
    if discarded and not discard_reason:
        discard_reason = f"confidence {confidence}/10 below threshold {CONFIDENCE_THRESHOLD}"

    return ValidatedFinding(
        title=title,
        description=description,
        confidence=confidence,
        discarded=discarded,
        discard_reason=discard_reason,
        protocol_warning=protocol_warning,
        on_chain_note=on_chain_note,
        checks_run=checks,
    )


async def validate_report(
    raw_report: str,
    contract_address: str | None,
    *,
    user_id: int = 0,
) -> tuple[str, list[ValidatedFinding]]:
    """
    Split a final report into chunks, validate each, return user-safe report
    and list of validated findings (confidence >= 7 only).
    """
    if not raw_report or not raw_report.strip():
        return "Hunt complete. No findings reported.", []

    sections = re.split(r"\n(?=#{1,3}\s|\*\*|###|\[CRITICAL|\[HIGH)", raw_report)
    if len(sections) <= 1:
        sections = [s.strip() for s in raw_report.split("\n\n") if len(s.strip()) > 40]
    if not sections:
        sections = [raw_report]

    validated_ok: list[ValidatedFinding] = []
    blocks: list[str] = []

    for section in sections:
        section = section.strip()
        if len(section) < 30:
            continue
        if not _looks_like_finding_section(section):
            continue

        v = await check(section, contract_address, user_id=user_id)
        if v.discarded or v.confidence < CONFIDENCE_THRESHOLD:
            continue
        validated_ok.append(v)
        blocks.append(v.to_report_block())

    if not blocks:
        return (
            "Hunt complete.\n\n"
            "No findings met the internal validation bar (confidence ≥ 7/10). "
            "Discarded items were sent to your debug/monitor feed only.",
            [],
        )

    header = f"## Validated findings ({len(blocks)})\n\n"
    return header + "\n\n".join(blocks), validated_ok


def _looks_like_finding_section(text: str) -> bool:
    lower = text.lower()
    if _web_evidence_boost(text)[0] > 0:
        return True
    if any(x in lower for x in ("critical", "high", "medium", "vulnerability", "reentrancy", "finding", "exploit")):
        return True
    return len(text) > 80 and any(p.search(text) for p, _ in PRIORITY_PATTERNS)
