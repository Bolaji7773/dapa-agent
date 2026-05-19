"""
semgrep_run.py <path>
Runs Semgrep with Solidity security ruleset.
"""
import sys
import subprocess
import json
import shutil


RULESETS = [
    "p/solidity",
    "p/smart-contracts",
]


def run(path: str) -> str:
    if not shutil.which("semgrep"):
        return "[SKIP] Semgrep not installed. Run: pip install semgrep"

    try:
        result = subprocess.run(
            ["semgrep", "--config", "p/solidity", "--json", path],
            capture_output=True, text=True, timeout=90
        )
        data = json.loads(result.stdout or "{}")
        findings = data.get("results", [])

        if not findings:
            return "[SEMGREP] No findings."

        out = []
        for f in findings[:10]:
            out.append(
                f"[{f.get('extra', {}).get('severity','?')}] "
                f"{f.get('check_id','?')} "
                f"at {f.get('path','')}:{f.get('start',{}).get('line','?')}\n"
                f"  {f.get('extra',{}).get('message','')[:150]}"
            )
        return "\n".join(out)

    except subprocess.TimeoutExpired:
        return "[SEMGREP] Timeout"
    except Exception as e:
        return f"[SEMGREP] Error: {e}"


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bounty-target/"
    print(run(path))