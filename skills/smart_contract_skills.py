"""
Smart Contract Vulnerability Skill Toolkit for DAPA.

Loaded before every contract audit. The contract agent hunts each bug
class one by one systematically (see agents/contract_agent.py).
"""

from __future__ import annotations

import re
from typing import Any, Iterator

from skills.extended_skills import EXTENDED_SKILLS

AUDIT_LAYERS: dict[int, dict[str, str]] = {
    1: {
        "name": "Static Pattern Matching",
        "description": "Known dangerous code patterns (grep, Slither detectors, semgrep).",
    },
    2: {
        "name": "Semantic Analysis",
        "description": "Data flow, privilege flow, access paths, state transitions.",
    },
    3: {
        "name": "Economic Simulation",
        "description": "Attack profitability, solvency, liquidity, liquidation, governance economics.",
    },
    4: {
        "name": "Differential Testing",
        "description": "Intended behavior (NatSpec/README) vs actual implementation.",
    },
    5: {
        "name": "Historical Exploit Matching",
        "description": "Similarity to past DeFi/NFT/bridge hacks.",
    },
    6: {
        "name": "LLM Reasoning",
        "description": "Business logic, invariants, role graphs, upgrade safety.",
    },
    7: {
        "name": "Confidence Scoring",
        "description": "Validator + Judge filter — only high-confidence findings reach user.",
    },
}

VULNERABILITY_CATEGORIES: dict[str, list[str]] = {
    "access_control": [
        "access_control", "privilege_escalation", "ownership_transfer", "timelock_bypass",
    ],
    "token_accounting": [
        "inflation_attack", "share_dilution", "rounding_exploits", "reward_miscalculation",
    ],
    "oracle": [
        "flash_loan_attack", "stale_oracle", "oracle_decimals", "manipulated_twap",
    ],
    "upgradeability": [
        "uninitialized_proxy", "storage_collision", "unsafe_upgrade",
    ],
    "signature": ["signature_replay", "domain_separator"],
    "defi_economic": [
        "flash_loan_attack", "frontrunning", "liquidity_manipulation", "fee_bypass", "insolvency",
    ],
    "liquidation": ["liquidation_errors"],
    "governance": ["governance_attacks"],
    "nft": ["nft_minting"],
    "cross_chain": ["cross_chain_replay", "bridge_accounting"],
    "randomness": ["weak_randomness"],
    "dos": ["denial_of_service", "reentrancy"],
    "precision": ["integer_overflow", "decimal_mismatch", "motion_math_order"],
    "state_machine": ["state_machine", "logic_error"],
    "emergency": ["pause_bypass"],
    "methodology": [
        "invariant_analysis", "role_graph_analysis", "upgrade_safety", "historical_exploit_match",
    ],
}

_BASE_SKILLS: dict[str, dict[str, Any]] = {
    "reentrancy": {
        "name": "Reentrancy",
        "swc": "SWC-107",
        "severity": "Critical",
        "layer": 1,
        "category": "dos",
        "description": """
      External call made before state update.
      Attacker contract re-enters the function
      before balance/state is updated, draining funds.
    """,
        "what_to_look_for": [
            "External calls before state changes",
            ".call{value:}() before balance = 0",
            "transfer() or send() before state update",
            "Missing ReentrancyGuard",
            "Cross-function reentrancy via shared state",
        ],
        "slither_detector": "reentrancy-eth",
        "grep_patterns": [
            r"\.call\{value",
            r"\.send\(",
            r"\.transfer\(",
        ],
        "semgrep_rule": "p/smart-contracts",
        "ask_ai": """
      Look at every external call in this contract.
      Is state updated BEFORE or AFTER the call?
      If after — is there a ReentrancyGuard modifier?
      Can an attacker contract receive ETH and
      call back into this function?
    """,
    },
    "access_control": {
        "name": "Broken Access Control",
        "swc": "SWC-105",
        "severity": "Critical",
        "layer": 2,
        "category": "access_control",
        "description": """
      Sensitive functions missing ownership checks.
      Anyone can call admin functions, upgrade contracts,
      drain funds, or change critical parameters.
    """,
        "what_to_look_for": [
            "Functions missing onlyOwner/onlyAdmin modifier",
            "initialize() callable more than once",
            "setOwner() or transferOwnership() unprotected",
            "upgradeTo() without access check",
            "mint() callable by anyone",
        ],
        "slither_detector": "unprotected-upgrade",
        "grep_patterns": [
            r"function initialize",
            r"function mint",
            r"function upgradeTo",
            r"function setOwner",
            r"function withdraw",
        ],
        "ask_ai": """
      List every sensitive function in this contract.
      Sensitive = changes owner, mints tokens,
      upgrades implementation, withdraws funds.
      For each one: what modifier protects it?
      If none — that is a critical finding.
    """,
    },
    "flash_loan_attack": {
        "name": "Flash Loan Price Manipulation",
        "swc": "SWC-136",
        "severity": "Critical",
        "layer": 3,
        "category": "oracle",
        "description": """
      Protocol reads price from AMM spot price.
      Attacker borrows huge amount via flash loan,
      manipulates the price within one transaction,
      exploits the wrong price, repays loan.
    """,
        "what_to_look_for": [
            "getPrice() reading from AMM directly",
            "Chainlink price used without staleness check",
            "Single oracle source — no TWAP",
            "reserve0/reserve1 used as price oracle",
            "No price deviation checks",
        ],
        "slither_detector": "oracle-manipulation",
        "grep_patterns": [
            r"getReserves\(",
            r"getPrice\(",
            r"latestAnswer\(",
            r"latestRoundData\(",
        ],
        "ask_ai": """
      How does this contract get asset prices?
      Is it reading from an AMM spot price?
      Is it using a single Chainlink call without
      checking if the price is stale?
      Can a flash loan move this price significantly?
    """,
    },
    "integer_overflow": {
        "name": "Integer Overflow / Underflow",
        "swc": "SWC-101",
        "severity": "High",
        "layer": 1,
        "category": "precision",
        "description": """
      Math wraps around at uint256 max or 0.
      In old Solidity without SafeMath or
      unchecked blocks in new Solidity.
    """,
        "what_to_look_for": [
            "unchecked { } blocks with arithmetic",
            "Solidity < 0.8.0 without SafeMath",
            "Subtraction that could go below zero",
            "Multiplication before division",
            "Cast from uint256 to uint128 or smaller",
        ],
        "slither_detector": "integer-overflow",
        "grep_patterns": [
            r"unchecked \{",
            r"pragma solidity \^0\.[0-7]",
        ],
        "ask_ai": """
      Find every unchecked block in this contract.
      For each arithmetic operation inside:
      Can the subtraction underflow to a huge number?
      Can the multiplication overflow uint256 max?
      What happens to the contract state if it does?
    """,
    },
    "inflation_attack": {
        "name": "ERC4626 Inflation Attack",
        "swc": "SWC-112",
        "severity": "Critical",
        "layer": 3,
        "category": "token_accounting",
        "description": """
      First depositor mints tiny shares, donates
      tokens directly to vault, inflating share price.
      Subsequent depositors get 0 shares due to
      rounding, attacker redeems and drains.
    """,
        "what_to_look_for": [
            "ERC4626 vault with no dead shares on deploy",
            "convertToShares with totalSupply == 0 branch",
            "No virtual shares or virtual assets offset",
            "totalAssets() reads raw token balance",
            "No minimum deposit check",
        ],
        "slither_detector": None,
        "grep_patterns": [
            r"totalSupply\(\) == 0",
            r"ERC4626",
            r"convertToShares",
            r"convertToAssets",
        ],
        "ask_ai": """
      Is this an ERC4626 vault?
      What happens on the very first deposit?
      Does it mint dead shares to zero address?
      Can an attacker donate tokens directly
      to inflate share price before others deposit?
    """,
    },
    "signature_replay": {
        "name": "Signature Replay Attack",
        "swc": "SWC-121",
        "severity": "High",
        "layer": 2,
        "category": "signature",
        "description": """
      Signed message used multiple times.
      No nonce or chain ID in signature,
      allowing same signature to be reused
      to drain funds or repeat actions.
    """,
        "what_to_look_for": [
            "ecrecover() without nonce tracking",
            "Signatures missing chainId",
            "No mapping to track used signatures",
            "Permit functions without deadline",
            "Meta-transactions without replay protection",
        ],
        "slither_detector": "arbitrary-send-erc20-permit",
        "grep_patterns": [
            r"ecrecover\(",
            r"recover\(",
            r"permit\(",
        ],
        "ask_ai": """
      Find every signature verification in this contract.
      Does it include a nonce that is marked as used?
      Does it include chainId to prevent cross-chain replay?
      Does it include a deadline?
      If any of these are missing — potential replay attack.
    """,
    },
    "uninitialized_proxy": {
        "name": "Uninitialized Proxy",
        "swc": "SWC-118",
        "severity": "Critical",
        "layer": 2,
        "category": "upgradeability",
        "description": """
      Upgradeable proxy implementation contract
      not initialized. Attacker calls initialize()
      on the implementation directly, becomes owner,
      then calls selfdestruct to brick the proxy.
    """,
        "what_to_look_for": [
            "Implementation contract with initialize()",
            "No _disableInitializers() in constructor",
            "OpenZeppelin Initializable without constructor guard",
            "UUPS proxy implementation directly accessible",
        ],
        "slither_detector": "uninitialized-local",
        "grep_patterns": [
            r"function initialize",
            r"Initializable",
            r"UUPSUpgradeable",
            r"_disableInitializers",
        ],
        "ask_ai": """
      Is this an upgradeable proxy?
      Can the implementation contract be initialized directly?
      Is _disableInitializers() called in the constructor?
      If not — attacker can initialize implementation
      and selfdestruct it, bricking all proxies.
    """,
    },
    "frontrunning": {
        "name": "Front-Running / MEV",
        "swc": "SWC-114",
        "severity": "High",
        "layer": 3,
        "category": "defi_economic",
        "description": """
      Transaction outcome depends on order.
      Attacker sees pending tx in mempool,
      submits their own tx with higher gas first,
      profits from the known outcome.
    """,
        "what_to_look_for": [
            "approve() followed by transferFrom()",
            "Slippage parameters missing or set to 0",
            "No deadline on swaps",
            "Commit-reveal scheme missing",
            "Large trades with no slippage protection",
        ],
        "slither_detector": None,
        "grep_patterns": [
            r"approve\(",
            r"slippage",
            r"amountOutMin",
            r"deadline",
        ],
        "ask_ai": """
      Are there any swap or trade functions?
      Do they have amountOutMin slippage protection?
      Do they have a deadline parameter?
      Can a sandwich attack profit from these transactions?
    """,
    },
    "logic_error": {
        "name": "Business Logic Error",
        "swc": "SWC-132",
        "severity": "High",
        "layer": 4,
        "category": "state_machine",
        "description": """
      Contract does something different from intended.
      Incorrect fee calculation, wrong accounting,
      state machine bypass, or broken invariants.
    """,
        "what_to_look_for": [
            "Fee calculated on wrong amount",
            "Rewards distributed before balance update",
            "Invariants that can be violated",
            "Wrong operator (> vs >=)",
            "Division before multiplication causing precision loss",
        ],
        "slither_detector": None,
        "grep_patterns": [
            r"fee",
            r"reward",
            r"totalSupply",
            r"balance",
        ],
        "ask_ai": """
      Read the README or NatSpec comments.
      What is this contract supposed to do?
      Now read the actual code.
      Does it actually do that?
      Can you find any case where the math is wrong
      or a state change happens in the wrong order?
    """,
    },
}

# Full toolkit: base + extended (40+ classes)
SKILLS: dict[str, dict[str, Any]] = {**_BASE_SKILLS, **EXTENDED_SKILLS}

SKILL_AUDIT_SYSTEM = """You are DAPA performing a focused smart-contract audit for ONE vulnerability class.
You receive grep hits, optional Slither detector output, and Solidity source excerpts.

Rules:
- Only report a REAL issue with evidence from the provided tool output or source lines.
- Cite function names and file paths when possible.
- Reference the SWC ID given in the prompt.
- If nothing actionable is found, respond with exactly: CLEAN
- Never invent code, files, or tool output."""


def _skill_sort_key(item: tuple[str, dict[str, Any]]) -> tuple[int, str]:
    key, skill = item
    return (int(skill.get("layer", 6)), key)


def iter_skills() -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (skill_key, skill_dict) ordered by layer then key."""
    for key, skill in sorted(SKILLS.items(), key=_skill_sort_key):
        yield key, skill


def iter_skills_by_layer(layer: int) -> Iterator[tuple[str, dict[str, Any]]]:
    for key, skill in iter_skills():
        if int(skill.get("layer", 6)) == layer:
            yield key, skill


def skill_count() -> int:
    return len(SKILLS)


def build_layers_context_block() -> str:
    lines = ["# DAPA 7-Layer Audit Architecture", ""]
    for num, meta in sorted(AUDIT_LAYERS.items()):
        lines.append(f"## Layer {num}: {meta['name']}")
        lines.append(meta["description"])
        lines.append("")
    lines.append("## Major vulnerability categories (must not skip)")
    for cat, keys in VULNERABILITY_CATEGORIES.items():
        lines.append(f"- **{cat.replace('_', ' ').title()}**: {', '.join(keys[:6])}")
        if len(keys) > 6:
            lines.append(f"  _(+{len(keys) - 6} more)_")
    return "\n".join(lines)


def build_skills_context_block() -> str:
    """Compact index for system prompts — layers + all bug classes."""
    lines = [
        build_layers_context_block(),
        "",
        f"# Skill index ({skill_count()} classes — hunt every one)",
        "Never skip a class. Never fabricate. Report CLEAN only with evidence.",
        "",
    ]
    current_layer = 0
    for key, skill in iter_skills():
        layer = int(skill.get("layer", 6))
        if layer != current_layer:
            current_layer = layer
            meta = AUDIT_LAYERS.get(layer, {})
            lines.append(f"\n### Layer {layer}: {meta.get('name', 'Analysis')}\n")
        checks = "; ".join(skill.get("what_to_look_for", [])[:4])
        lines.append(
            f"- **{skill['name']}** (`{key}`, {skill['swc']}, {skill['severity']}) — "
            f"{checks}"
        )
    return "\n".join(lines)


def grep_corpus(corpus: str, pattern: str, *, max_hits: int = 40) -> str:
    """Search in-memory Solidity corpus (no shell)."""
    if not corpus or not pattern:
        return ""
    try:
        rx = re.compile(pattern)
    except re.error:
        return ""
    hits: list[str] = []
    current_file = ""
    for line in corpus.splitlines():
        if line.startswith("=== FILE:"):
            current_file = line.strip("= ").replace("FILE: ", "")
            continue
        if rx.search(line):
            hits.append(f"{current_file}: {line.strip()}" if current_file else line.strip())
            if len(hits) >= max_hits:
                break
    return "\n".join(hits)


def resolve_search_root(repo_path: str) -> str:
    """Prefer src/ or contracts/; fall back to repo root."""
    import os

    for sub in ("src", "contracts"):
        candidate = os.path.join(repo_path, sub)
        if os.path.isdir(candidate):
            return candidate
    return repo_path


def is_clean_ai_response(text: str) -> bool:
    """True when AI reports no finding for this skill."""
    upper = (text or "").upper().strip()
    if not upper:
        return True
    if upper == "CLEAN":
        return True
    if upper.startswith("CLEAN") and len(upper) < 80:
        return True
    return False
