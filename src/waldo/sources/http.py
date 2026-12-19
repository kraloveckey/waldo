"""HTTP fetching shared by all sources.

- Candidate URLs are tried in order; the first that answers 200 or 304 wins.
- Conditional requests (ETag / Last-Modified) avoid re-downloading unchanged feeds.
- The body is streamed with a hard size cap, so a hostile or broken server cannot exhaust memory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


class FetchError(RuntimeError):
    """All candidate URLs failed. ``attempts`` holds one line per URL."""

    def __init__(self, attempts: list[str]) -> None:
        super().__init__("; ".join(attempts))
        self.attempts = attempts


class TooLargeError(RuntimeError):
    pass


@dataclass
class Fetched:
    url: str
    status: int  # 200 or 304
    body: bytes = b""
    etag: str | None = None
    last_modified: str | None = None
    content_type: str | None = None
    link: str | None = None  # RFC 8288 Link header, for APIs that page with cursors (GitHub)
    attempts: list[str] = field(default_factory=list)

    @property
    def not_modified(self) -> bool:
        return self.status == 304


def _read_capped(response: httpx.Response, max_bytes: int) -> bytes:
    declared = response.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > max_bytes:
        raise TooLargeError(f"content-length {declared} exceeds cap {max_bytes}")
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise TooLargeError(f"body exceeds cap {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch(
    client: httpx.Client,
    urls: list[str],
    *,
    etag: str | None = None,
    last_modified: str | None = None,
    cached_url: str | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    headers: dict[str, str] | None = None,
) -> Fetched:
    """Fetch the first working candidate. Validators are only sent to the URL they came from."""
    attempts: list[str] = []
    for url in urls:
        req_headers = dict(headers or {})
        if url == cached_url:
            if etag:
                req_headers["If-None-Match"] = etag
            if last_modified:
                req_headers["If-Modified-Since"] = last_modified
        try:
            with client.stream(
                "GET", url, headers=req_headers, timeout=DEFAULT_TIMEOUT, follow_redirects=True
            ) as response:
                if response.status_code == 304:
                    return Fetched(
                        url=url, status=304, etag=etag, last_modified=last_modified, attempts=attempts
                    )
                if response.status_code != 200:
                    # NVD (and others) explain client errors in a "message" header; never the body,
                    # which may echo the request
                    reason = re.sub(r"[^\w .,:;'()/-]", "", response.headers.get("message", ""))[:200]
                    attempts.append(
                        f"{url}: HTTP {response.status_code}" + (f" ({reason})" if reason else "")
                    )
                    continue
                body = _read_capped(response, max_bytes)
                return Fetched(
                    url=url,
                    status=200,
                    body=body,
                    etag=response.headers.get("etag"),
                    last_modified=response.headers.get("last-modified"),
                    content_type=response.headers.get("content-type"),
                    link=response.headers.get("link"),
                    attempts=attempts,
                )
        except TooLargeError as exc:
            attempts.append(f"{url}: {exc}")
        except httpx.HTTPError as exc:
            attempts.append(f"{url}: {type(exc).__name__}")
    raise FetchError(attempts or ["no urls configured"])
