"""
nuclei_run.py <domain>
Runs Nuclei with critical/high severity templates on a web target.
"""
import sys
import subprocess
import shutil


def run(domain: str) -> str:
    if not shutil.which("nuclei"):
        return "[SKIP] Nuclei not installed. Run: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

    target = domain if domain.startswith("http") else f"https://{domain}"

    try:
        result = subprocess.run(
            [
                "nuclei", "-u", target,
                "-severity", "critical,high,medium",
                "-silent",
                "-timeout", "10",
                "-rate-limit", "50",
            ],
            capture_output=True, text=True, timeout=180
        )
        out = result.stdout.strip()
        return out if out else "[NUCLEI] No findings on this target."

    except subprocess.TimeoutExpired:
        return "[NUCLEI] Timeout after 180s"
    except Exception as e:
        return f"[NUCLEI] Error: {e}"


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("error: usage: nuclei_run.py <domain>")
        sys.exit(1)
    print(run(sys.argv[1]))