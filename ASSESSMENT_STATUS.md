# DAPA Assessment — Honest Status (living doc)

This maps the external audit to **current code**. Items marked ✅ are implemented; ⚠️ partial; ❌ not yet.

## Already fixed (audit was written against older code)

| Audit claim | Current reality |
|-------------|-------------------|
| web_agent only 5 URLs | ✅ `MAX_URLS=50` |
| tiny Nuclei subset | ✅ full `~/nuclei-templates/` |
| no API discovery | ✅ `api_agent.py` (ffuf, GraphQL, katana) |
| no scope engine | ✅ `scope_engine.py` + coordinator filter |
| no gitleaks/trivy | ✅ `code_agent.py` + check_tools installers |
| no deduplication | ✅ `FindingDeduplicator` in validator + coordinator |
| no echidna harness | ✅ Per-user Echidna temp files in `contract_agent.py` |
| AI hallucination unchecked | ✅ hard-stop in agent_loop + verified_run reality checks |

## Smart contract taxonomy (7 layers)

| Item | Status |
|------|--------|
| 39 vulnerability skills (base + extended) | ✅ `smart_contract_skills.py` + `extended_skills.py` |
| 7-layer audit architecture in prompts | ✅ layers 1–6 in hunt; layer 7 = validator/judge |
| Layer-by-layer `audit_contract()` | ✅ `contract_agent.py` |
| Cost control: AI on grep/Slither hits only | ✅ `SKILL_AI_ON_HIT_ONLY` (default true); layers 5–6 always AI |
| Category coverage (access, oracle, NFT, bridge, …) | ✅ `VULNERABILITY_CATEGORIES` |
| Unit tests | ✅ `tests/test_skill_taxonomy.py` |
| Economic simulation (Forge + Echidna) | ✅ `contract_deep_analysis.run_economic_simulation` |
| NatSpec differential testing | ✅ `run_natspec_differential` |
| Storage layout / proxy review | ✅ `run_storage_layout_check` |
| PoC generation + forge verify | ✅ `poc_agent` + `DAPA_POC_VERIFY` |

## Implemented in this pass

| Item | Status |
|------|--------|
| Layered recon (amass, assetfinder, crt.sh, waybackurls) | ✅ `recon_agent.py` |
| Asset inventory in session | ✅ `asset_inventory.py` |
| JS/SPA agent | ✅ `agents/js_agent.py` |
| Skip contract_agent on non-Solidity repos | ✅ `repo_utils.py` + coordinator |
| PoC priority by severity | ✅ coordinator sorts CRITICAL/HIGH first |
| Coordinator dedup regression | ✅ fixed `_validate_and_store` |
| Parallel web agent URL testing | ✅ `agents/web_agent.py` |
| API ffuf parsing robustness | ✅ `agents/api_agent.py` |
| Basic secret fallback scanning | ✅ `agents/code_agent.py` |
| Smart contract detection heuristics | ✅ `agents/contract_agent.py` |
| Report validation fallback | ✅ `agents/report_agent.py` |
| Smarter PoC prompt heuristics | ✅ `agents/poc_agent.py` |

## Still open (honest gaps)

### Recon & assets
- ❌ DNS bruteforce / full OSINT graph (Subjack, dnsx dedicated pipeline)
- ❌ Persistent DB asset tables (only session JSON today)
- ❌ Iterative scope growth (recon → feed → re-recon loop)

### Web & API
- ❌ OWASP ZAP / Burp automation
- ❌ Authenticated crawling / session tokens
- ❌ Parameter mining (arjun, param-miner)
- ❌ dalfox / dedicated XSS chains
- ❌ Dedicated web evidence rules outside LLM

### Code
- ❌ Deep JS/TS static analysis (eslint security, semgrep taint for Node)
- ❌ bandit/safety/npm-audit as first-class agents
- ❌ Container/CI config scanning

### Smart contracts
- ❌ manticore / hevm / mythx integration
- ❌ On-chain state reads (cast storage slots) in audit loop
- ❌ Formal invariant library beyond basic echidna template

### Orchestration
- ❌ Target risk scoring before agent dispatch
- ❌ Retry/backoff policy per tool
- ❌ Better session/asset persistence and status tracking

### Validation
- ⚠️ Judge + LLM still heavy for web findings — needs deterministic web rules
- ❌ CVSS scoring / structured JSON export to issue trackers

### World-class bar
> **Verdict:** Strong multi-agent skeleton with real tools and anti-hallucination guards. Not yet world-class — needs auth flows, broader static analysis, fuzzing depth, and evidence-rich triage.

## Recommended next sprint

1. `auth_agent.py` — login forms, JWT checks, session fixation templates  
2. `validator_web.py` — non-LLM rules for nuclei/sqlmap evidence  
3. `asset_inventory.py` persistence into DB or JSON tables  
4. `cast call` / storage diff for deployed contracts  
5. `report_agent.py` structured JSON outputs
