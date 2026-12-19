"""PoC-in-GitHub index (``type: poc_github``): which public GitHub repositories claim a PoC for a CVE.

The index (github.com/nomi-sec/PoC-in-GitHub) keeps one README with every CVE and its repositories,
grouped by year. One download (ETag, ~8 MB) gives the whole picture; the collector stores one event per
CVE and an added repository shows up as an updated event. Per-repository details (stars, dates,
forks) live in ``<year>/<CVE>.json`` and are read only for new repositories (see ``waldo.exploits``).

PoC repositories are untrusted: Waldo stores and shows links, it never clones or runs them.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

YEAR_RE = re.compile(r"^## (\d{4})\s*$")
CVE_RE = re.compile(r"^### (CVE-\d{4}-\d{4,})(?: \((\d{4}-\d{2}-\d{2})\))?\s*$")
REPO_RE = re.compile(r"^- \[([\w.-]+/[\w.-]+)\]\((https://github\.com/[\w.-]+/[\w.-]+)\)\s*$")
DEFAULT_MAX_MB = 32
DEFAULT_BACKFILL = timedelta(days=730)


class PocEntry:
    __slots__ = ("cve", "description", "published", "repos")

    def __init__(self, cve: str, published: date | None) -> None:
        self.cve = cve
        self.published = published
        self.description: list[str] = []
        self.repos: list[tuple[str, str]] = []  # (owner/name, url)


def parse_index(text: str, min_year: int = 0) -> list[PocEntry]:
    """Parse the README. Raises ``SourceParseError`` if it does not look like the index at all."""
    entries: list[PocEntry] = []
    current: PocEntry | None = None
    in_code = False
    year = 9999
    for line in text.splitlines():
        if m := YEAR_RE.match(line):
            year = int(m.group(1))
            current = None
            continue
        if year < min_year:
            continue
        if m := CVE_RE.match(line):
            published = date.fromisoformat(m.group(2)) if m.group(2) else None
            current = PocEntry(m.group(1), published)
            entries.append(current)
            in_code = False
            continue
        if current is None:
            continue
        if line.startswith("<code>"):
            in_code = True
            line = line[len("<code>") :]
        if in_code:
            done = "</code>" in line
            current.description.append(line.split("</code>")[0])
            in_code = not done
            continue
        if m := REPO_RE.match(line):
            current.repos.append((m.group(1), m.group(2)))
    if not entries and min_year == 0:
        raise SourceParseError("no '### CVE-…' sections found: not the PoC-in-GitHub index?")
    return entries


def to_event(entry: PocEntry, source_id: str, repo: str) -> Event:
    year = entry.cve.split("-")[1]
    description = " ".join(x.strip() for x in entry.description).strip() or None
    return Event(
        source_id=source_id,
        guid=entry.cve,
        kind="intel",
        title=entry.cve,
        url=f"https://github.com/{repo}/blob/master/{year}/{entry.cve}.json",
        published_at=datetime.combine(entry.published, datetime.min.time(), UTC) if entry.published else None,
        ids=[entry.cve],
        summary=description,
        references=[
            Reference(url=url, type="poc", source_id=source_id, title=name) for name, url in entry.repos
        ],
    )


class PocGithubSource(BaseSource):
    type = "poc_github"

    @property
    def raw_base(self) -> str:
        return f"https://raw.githubusercontent.com/{self.config.repo}/master/"

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        urls = [str(u) for u in self.config.urls] or [self.raw_base + "README.md"]
        got = fetch(
            client,
            urls,
            etag=state.etag,
            last_modified=state.last_modified,
            cached_url=state.last_url,
            max_bytes=(self.config.max_mb or DEFAULT_MAX_MB) * 1024 * 1024,
        )
        new_state = SourceState(etag=got.etag, last_modified=got.last_modified, last_url=got.url)
        if got.not_modified:
            return FetchResult(state=new_state, not_modified=True, url=got.url)
        backfill = self.config.backfill or DEFAULT_BACKFILL
        min_year = (datetime.now(UTC) - backfill).year
        entries = parse_index(got.body.decode("utf-8", errors="replace"), min_year=min_year)
        repo = self.config.repo or "nomi-sec/PoC-in-GitHub"
        events = [to_event(e, self.id, repo) for e in entries if e.repos]
        return FetchResult(events=events, state=new_state, url=got.url)
