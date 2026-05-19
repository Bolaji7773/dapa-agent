# DAPA Bug Bounty Agent

Telegram-controlled bug bounty hunting agent. Smart contract + web app pipelines.

## Quick Setup

```bash
# 1. Clone and install
pip install -r requirements.txt

# 2. Configure
cp .env.example .env
# Edit .env — add your Telegram token + AI keys

# 3. Run
python bot.py
```

## Install External Tools (optional but recommended)

### Go tools (web hunting)
```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest    #dine
go install github.com/projectdiscovery/httpx/cmd/httpx@latest   #done
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest  #done
go install github.com/projectdiscovery/katana/cmd/katana@latest   #,,,,
go install github.com/tomnomnom/waybackurls@latest     #done
```

### Python tools (contract analysis)
```bash
pip install slither-analyzer semgrep
```

### Foundry (PoC testing)
```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

### Rust tools (build from source)
```bash
# feroxbuster
cargo install feroxbuster #don...

# rustscan
cargo install rustscan # done
```

## Commands

| Command | What it does |
|---------|-------------|
| `/scope <url>` | Parse program scope from Immunefi/H1/Bugcrowd |
| `/hunt <address>` | Full smart contract audit pipeline |
| `/web <domain>` | Web app vulnerability hunt |
| `/recon <domain>` | Subdomain + asset enumeration |
| `/validate <finding>` | Check if finding is real + in scope |
| `/poc <finding>` | Generate Forge PoC test |
| `/report <finding>` | Format Immunefi submission |
| `/triage` | Rank all session findings |
| `/status` | Show session state |
| `/clear` | Clear session |

## Architecture

```
Telegram → bot.py → router.py → skill_loader.py (loads .md on demand)
                              → tool_runner.py (runs tools as subprocess)
                              → ai_client.py (Groq → Gemini → OpenRouter)
                              → session.py (persists to /tmp/dapa_session.json)
```

Skills are loaded only when needed — zero token waste.




# Open WSL terminal then:
cd /mnt/c/Users/user/Desktop/Esu/agent

# Add tools to PATH (do this once)
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc
echo 'export PATH=$PATH:$HOME/.cargo/bin' >> ~/.bashrc
source ~/.bashrc

# Verify tools work
which nuclei
which feroxbuster
which waybackurls

# Then run your bot from here
python bot.py

cd /mnt/c/Users/user/Desktop/Esu/agent
./run.sh

.venv/bin/python bot.py
cd /mnt/c/Users/user/Desktop/Esu/agent
.venv/bin/pip install slither-analyzer semgrep

.venv/bin/pip install mythril
pip install mythril
.venv/bin/pip install panoramix-decompiler

## Smart contract skill toolkit (7 layers, 35+ classes)

`skills/smart_contract_skills.py` + `skills/extended_skills.py` define the full taxonomy:

| Layer | Role |
|-------|------|
| 1 | Static pattern matching (grep, Slither) |
| 2 | Semantic analysis (access control, signatures, state) |
| 3 | Economic simulation (flash loans, liquidation, governance) |
| 4 | Differential testing (spec vs code) |
| 5 | Historical exploit matching |
| 6 | LLM reasoning (invariants, role graph, upgrade safety) |
| 7 | Confidence scoring (`validator` + `judge_finding`) |

**Categories covered:** access control (roles, ownership, timelock), token accounting (dilution, rounding, rewards), oracle (stale/TWAP/decimals), upgradeability, signatures, DeFi economics, liquidation, governance, NFT, cross-chain, randomness, DoS, precision/decimals, state machines, emergency/pause bypass.

The **contract agent** runs `audit_contract()` layer-by-layer: grep → Slither → AI per class. By default `SKILL_AI_ON_HIT_ONLY=true` skips AI when there are no grep/Slither hits (layers 5–6 always run AI). Set `SKILL_AI_ON_HIT_ONLY=false` for a full AI pass on every class.

Tests: `python -m unittest tests.test_skill_taxonomy tests.test_contract_deep -v`

### Deep contract layers (not “future work” anymore)

After the 39-class skill pass, `contract_deep_analysis.py` runs:

| Layer | What runs |
|-------|-----------|
| Storage / upgrade | `slither --print storage-layout` + AI proxy collision review |
| Economic (L3) | AI-generated `test/DapaEconomic.t.sol` + `forge test` + Echidna properties |
| NatSpec diff (L4) | NatSpec vs code AI review per documented function |
| PoC verify | `poc_agent` writes `test/DapaPoC_*.t.sol` and runs `forge test` |

Env toggles (all default `true`):

- `DAPA_DEEP_CONTRACT` — master switch for deep layers
- `DAPA_ECONOMIC_FUZZ` — Forge + Echidna economic tests
- `DAPA_NATSPEC_DIFF` — specification vs implementation
- `DAPA_STORAGE_LAYOUT` — storage / proxy layout
- `DAPA_POC_VERIFY` — compile/run generated PoCs

## Pashov Audit Group skills

On startup, `check_tools.py` clones or updates `https://github.com/pashov/skills.git` into `~/.dapa/skills`. The contract agent loads `solidity-auditor/*.md` (8k char cap) into every skill-audit AI call.

## GitHub repos from chat (no local path required)

Paste a GitHub URL in Telegram — DAPA clones to `/tmp/dapa-target/` automatically:

- `audit https://github.com/org/repo`
- `/repo https://github.com/org/repo`
- `/hunt https://github.com/org/repo` (Solidity repos)
- Short messages that are mostly just a GitHub link

All agents (`code_agent`, `contract_agent`, semgrep, slither) share the same clone. Cleanup runs when the hunt ends.

Optional: still supports explicit local path if you pass a folder **without** a GitHub URL in the same message.

## Audit gap fixes (web scope, secrets, API discovery)

- **web_agent**: up to 50 URLs; nuclei uses full `~/nuclei-templates/`
- **scope_engine.py**: filters recon URLs before web/api agents
- **code_agent**: gitleaks + trivy after semgrep
- **api_agent**: ffuf API wordlist, GraphQL probe, katana (`~/.dapa/wordlists/api-endpoints.txt`)
- **validator**: `FindingDeduplicator` drops duplicate findings per hunt
- **contract_agent**: generates `/tmp/EchidnaTest.sol` harness after slither

Run tests: `python -m unittest tests.test_audit_fixes tests.test_skill_taxonomy -v`

## Anti-hallucination / self-test

Send `/selftest` in Telegram. It runs `echo`, `which python3`, and `which <bounty-tool>` via `verified_run`. All three must return real stdout or hunts will hard-stop on empty tool output.

## The Judge (false-positive filter)

`validator.judge_finding()` runs on every potential finding **before** confidence scoring. Findings must be `VALID` with judge confidence ≥ 7 **and** final validator confidence ≥ 7 to reach the user.