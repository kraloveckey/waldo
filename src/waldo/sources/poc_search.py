"""Fresh PoC repositories straight from GitHub search (ADR-056).

The PoC-in-GitHub index (``poc_github``) is complete but refreshed a few times a day. This source asks
GitHub itself every ``interval`` (30 min) for repositories created since the last run whose name or
description names a CVE of this year or the last one, so a new PoC reaches the exploit feed within
the hour.

One event per repository: its CVE ids and the repository as a ``poc`` reference. Collections
("awesome", lists, more than ten CVEs) and forks without their own changes are left out; archived
repositories count. Repositories are untrusted: Waldo
stores their name, description and link, and never downloads or runs them (ADR-025).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import FetchError

CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.IGNORECASE)
COLLECTION_RE = re.compile(r"awesome|collection|cheat-?sheet|\blist\b|-list|roundup|weekly|monthly", re.I)
MAX_CVES = 10  # more in one repository: a collection, not a PoC; it would mark every one as "PoC public"
FORK_CHANGED = timedelta(hours=1)  # a fork counts when it got its own pushes after it was made
FIRST_LOOKBACK = timedelta(days=2)
MAX_PAGES = 3


def cves_of(repo: dict[str, Any]) -> list[str]:
    text = f"{repo.get('name') or ''} {repo.get('description') or ''}"
    return list(dict.fromkeys(f"CVE-{y}-{n}" for y, n in CVE_RE.findall(text)))


def _fork_changed(repo: dict[str, Any]) -> bool:
    try:
        created = datetime.fromisoformat(str(repo["created_at"]).replace("Z", "+00:00"))
        pushed = datetime.fromisoformat(str(repo["pushed_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return False
    return pushed - created > FORK_CHANGED


def to_event(repo: dict[str, Any], source_id: str) -> Event | None:
    if repo.get("fork") and not _fork_changed(repo):
        return None  # an untouched copy adds nothing to the original
    full = str(repo.get("full_name") or "")
    cves = cves_of(repo)
    if not full or not cves or len(cves) > MAX_CVES or COLLECTION_RE.search(full):
        return None
    try:
        published = datetime.fromisoformat(str(repo["created_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        published = None
    url = str(repo.get("html_url") or f"https://github.com/{full}")
    description = str(repo.get("description") or "").strip() or None
    return Event(
        source_id=source_id,
        guid=full,
        kind="intel",
        title=f"{', '.join(cves)}: {full}",
        url=url,
        published_at=published,
        ids=cves,
        summary=description[:500] if description else None,
        references=[Reference(url=url, type="poc", source_id=source_id, title=full)],
    )


class PocSearchSource(BaseSource):
    type = "poc_search"

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        now = datetime.now(UTC)
        since = datetime.fromisoformat(state.cursor) if state.cursor else now - FIRST_LOOKBACK
        since -= timedelta(minutes=10)  # GitHub indexes new repositories with a short delay
        headers = {"Accept": "application/vnd.github+json"}
        token = self.config.auth.get("github_token")
        if token is not None and token.get_secret_value():
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        years = f"CVE-{now.year} OR CVE-{now.year - 1}"
        query = f"{years} in:name,description created:>={since.strftime('%Y-%m-%dT%H:%M:%SZ')} fork:true"
        events: list[Event] = []
        seen = 0
        for page in range(1, MAX_PAGES + 1):
            try:
                r = client.get("https://api.github.com/search/repositories", headers=headers, timeout=30.0,
                               params={"q": query, "sort": "updated", "order": "desc", "per_page": 100,
                                       "page": page})  # fmt: skip
                r.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise FetchError([f"GitHub search: HTTP {exc.response.status_code}"]) from None
            except httpx.HTTPError as exc:
                raise FetchError([f"GitHub search: {type(exc).__name__}"]) from None
            try:
                data = r.json()
            except ValueError:
                raise SourceParseError("GitHub search: not JSON") from None
            items = data.get("items") if isinstance(data, dict) else None
            if not isinstance(items, list):
                raise SourceParseError("GitHub search: no items list")
            items = [i for i in items if isinstance(i, dict)]
            seen += len(items)
            events += [e for e in (to_event(i, self.id) for i in items) if e is not None]
            if len(items) < 100:
                break
        notes = [f"{seen} new repositories since {since:%Y-%m-%d %H:%M}, {len(events)} name a CVE"]
        return FetchResult(
            events=events, state=SourceState(cursor=now.isoformat()), url=str(r.url), notes=notes
        )
