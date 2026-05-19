"""
slither_run.py <path>
Runs Slither on a directory of Solidity files.
Returns JSON-parsed high/critical findings.
"""
import sys
import subprocess
import json
import shutil


def run(path: str) -> str:
    if not shutil.which("slither"):
        return "[SKIP] Slither not installed. Run: pip install slither-analyzer"

    try:
        result = subprocess.run(
            ["slither", path, "--json", "-"],
            capture_output=True, text=True, timeout=120
        )
        raw = result.stdout.strip()
        if not raw:
            return f"[SLITHER] No JSON output. stderr: {result.stderr[:500]}"

        data = json.loads(raw)
        detectors = data.get("results", {}).get("detectors", [])

        # Filter to high/critical only
        interesting = [
            d for d in detectors
            if d.get("impact") in ("High", "Medium") or d.get("confidence") == "High"
        ]

        if not interesting:
            return "[SLITHER] No high/medium findings detected."

        out = []
        for d in interesting[:15]:  # cap at 15
            out.append(
                f"[{d.get('impact','?')}/{d.get('confidence','?')}] "
                f"{d.get('check','?')}: {d.get('description','')[:200]}"
            )
        return "\n".join(out)

    except subprocess.TimeoutExpired:
        return "[SLITHER] Timeout after 120s"
    except json.JSONDecodeError as e:
        return f"[SLITHER] JSON parse error: {e}"
    except Exception as e:
        return f"[SLITHER] Error: {e}"


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bounty-target/"
    print(run(path))