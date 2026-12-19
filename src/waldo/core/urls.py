"""URL normalization for reference dedup.

Lesson from the reference LLM digest (RESEARCH §5): links wrapped in redirectors never compare
equal and hide the real target. Waldo unwraps known redirectors and strips tracking parameters.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

TRACKING_PREFIXES = ("utm_",)
TRACKING_PARAMS = {"fbclid", "gclid", "mc_cid", "mc_eid"}
REDIRECTORS = {("www.google.com", "/url"), ("google.com", "/url")}
MAX_UNWRAP = 5


def _unwrap(url: str) -> str:
    for _ in range(MAX_UNWRAP):
        parts = urlsplit(url)
        if (parts.hostname or "", parts.path) not in REDIRECTORS:
            return url
        params = dict(parse_qsl(parts.query))
        target = params.get("q") or params.get("url")
        if not target or not target.startswith(("http://", "https://")):
            return url
        url = target
    return url


def normalize_url(url: str) -> str:
    """Canonical form for comparison: unwrapped, lowercase scheme/host, no default port or tracking params."""
    url = _unwrap(url.strip())
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    netloc = host if port is None or (scheme, port) in (("http", 80), ("https", 443)) else f"{host}:{port}"
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k not in TRACKING_PARAMS and not k.startswith(TRACKING_PREFIXES)
    ]
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, urlencode(query), parts.fragment))
