"""In-scope URL filtering for web hunts."""

from __future__ import annotations

from urllib.parse import urlparse, urlunparse


def _normalize_url(url: str) -> str:
    if not url:
        return ""
    if "://" not in url:
        url = f"https://{url}"
    parsed = urlparse(url)
    normalized = parsed._replace(fragment="")
    return urlunparse(normalized)


def _normalize_path(path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return path


class ScopeEngine:
    def __init__(
        self,
        allowed_domains: list[str],
        allowed_paths: list[str] | None = None,
        allowed_urls: list[str] | None = None,
        blocked_paths: list[str] | None = None,
    ):
        self.allowed = [d.lower().lstrip(".") for d in allowed_domains if d]
        self.allowed_paths = [_normalize_path(p) for p in (allowed_paths or [])]
        self.allowed_urls = [_normalize_url(u) for u in (allowed_urls or []) if u]
        self.blocked = blocked_paths or [
            "/admin",
            "/delete",
            "/destroy",
            "/drop",
            "/truncate",
            "/reset",
        ]

    def is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        domain = (parsed.netloc or "").lower()
        path = parsed.path or "/"
        normalized_url = _normalize_url(url)

        if not domain:
            return False

        if any(normalized_url.startswith(allowed) for allowed in self.allowed_urls):
            return True

        if any(path.startswith(allowed) for allowed in self.allowed_paths):
            if any(domain == d or domain.endswith(f".{d}") for d in self.allowed):
                return True

        in_scope = any(
            domain == d or domain.endswith(f".{d}")
            for d in self.allowed
        )
        if not in_scope:
            return False

        if any(path.startswith(b) for b in self.blocked):
            return False

        return True

    def filter_urls(self, urls: list[str]) -> list[str]:
        seen: set[str] = set()
        safe: list[str] = []
        for u in urls:
            if not u or u in seen:
                continue
            if self.is_in_scope(u):
                seen.add(u)
                safe.append(u)
        return safe


def target_domain(target: str) -> str:
    """Extract bare domain from target URL or hostname."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        return (urlparse(t).netloc or t).lower()
    return t.split("/")[0].lower()
