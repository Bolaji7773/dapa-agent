"""
platform_scrape.py <url>
Scrapes bug bounty scope from Immunefi, HackerOne, or Bugcrowd.
Returns raw text of scope section.
"""
import sys
import httpx
from bs4 import BeautifulSoup


HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
}


def scrape(url: str) -> str:
    try:
        r = httpx.get(url, headers=HEADERS, timeout=30, follow_redirects=True)
        soup = BeautifulSoup(r.text, "html.parser")

        # Remove script/style noise
        for tag in soup(["script", "style", "nav", "footer"]):
            tag.decompose()

        text = soup.get_text(separator="\n", strip=True)

        # Find scope section
        lines = text.split("\n")
        scope_lines = []
        in_scope = False

        for line in lines:
            l = line.lower()
            if any(k in l for k in ["in scope", "scope", "assets", "reward", "bounty"]):
                in_scope = True
            if in_scope:
                scope_lines.append(line)
            if len(scope_lines) > 200:
                break

        return "\n".join(scope_lines) if scope_lines else text[:3000]

    except Exception as e:
        return f"error scraping {url}: {e}"


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("error: usage: platform_scrape.py <url>")
        sys.exit(1)
    print(scrape(sys.argv[1]))