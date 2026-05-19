"""
fetch_source.py <address>
Fetches verified Solidity source from Etherscan API.
Saves to /tmp/bounty-target/
"""
import sys
import os
import json
import httpx
import pathlib

ETHERSCAN_KEY = os.getenv("ETHERSCAN_API_KEY", "")
OUT_DIR = pathlib.Path("/tmp/bounty-target")


def fetch(address: str):
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    url = (
        f"https://api.etherscan.io/api"
        f"?module=contract&action=getsourcecode"
        f"&address={address}&apikey={ETHERSCAN_KEY}"
    )
    r = httpx.get(url, timeout=30)
    data = r.json()

    if data.get("status") != "1":
        print(f"error: {data.get('message', 'unknown')}")
        sys.exit(1)

    result = data["result"][0]
    contract_name = result.get("ContractName", "Contract")
    source = result.get("SourceCode", "")

    # Handle multi-file JSON format
    if source.startswith("{{"):
        source = source[1:-1]  # strip extra braces
        try:
            files = json.loads(source).get("sources", {})
            for path, content in files.items():
                out_path = OUT_DIR / path.replace("/", "_")
                out_path.write_text(content.get("content", ""))
                print(f"saved: {out_path}")
        except json.JSONDecodeError:
            (OUT_DIR / f"{contract_name}.sol").write_text(source)
    elif source.startswith("{"):
        try:
            files = json.loads(source).get("sources", {})
            for path, content in files.items():
                out_path = OUT_DIR / path.replace("/", "_")
                out_path.write_text(content.get("content", ""))
                print(f"saved: {out_path}")
        except json.JSONDecodeError:
            (OUT_DIR / f"{contract_name}.sol").write_text(source)
    else:
        path = OUT_DIR / f"{contract_name}.sol"
        path.write_text(source)
        print(f"saved: {path}")

    abi = result.get("ABI", "")
    (OUT_DIR / f"{contract_name}.abi.json").write_text(abi)

    proxy = result.get("Implementation", "")
    if proxy and proxy != "0x0000000000000000000000000000000000000000":
        print(f"proxy_implementation: {proxy}")
        fetch(proxy)

    print(f"ok: {contract_name} at {address}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("error: usage: fetch_source.py <address>")
        sys.exit(1)
    fetch(sys.argv[1])