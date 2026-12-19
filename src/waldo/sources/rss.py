"""RSS 2.0 and Atom feeds: vendor advisories, CERTs, security news (ADR-051).

One entry becomes one event. What an entry says is taken as text: the title, a plain-text summary
(HTML removed), the link, the date, and the identifiers found in them – CVE ids and the vendor's own
ids (FG-IR-24-123, USN-7123-1, ICSA-24-123-01, GHSA-…).

How the kinds differ downstream:

* ``advisory`` (vendors, CERTs) – correlated with the CVE records it names and matched like any
  advisory: an entry without a CVE id becomes its own threat and may match a watch item by text.
* ``news`` (tier B) – kept only when it names a CVE. It never creates a match by itself (the
  matcher ignores news); it adds a reference to the threat and, through its title, the "source
  reports active exploitation" signal.

Feeds are untrusted XML: a document with an entity declaration is refused before parsing (no
entity expansion, no external entities), size is capped by the HTTP layer, and only the first
``max_entries`` entries are read (default 100).
"""

from __future__ import annotations

import hashlib
import html
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Literal

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

DEFAULT_MAX_ENTRIES = 100
SUMMARY_MAX = 1200
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
VENDOR_IDS = re.compile(
    r"\b(FG-IR-\d{2}-\d{3,4}|USN-\d{3,5}-\d{1,2}|ICSA-\d{2}-\d{3}-\d{2}[A-Z]?|AA\d{2}-\d{3}[A-Z]?"
    r"|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|DSA-\d{4,5}-\d|RHSA-\d{4}:\d{4,5})\b"
)
TAG_RE = re.compile(r"<[^>]+>")
SPACE_RE = re.compile(r"\s+")
ATOM = "{http://www.w3.org/2005/Atom}"
DC = "{http://purl.org/dc/elements/1.1/}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"


def plain(value: str | None) -> str:
    """HTML (often escaped twice in feeds) → one line of text."""
    if not value:
        return ""
    text = value
    for _ in range(2):  # &amp;lt;b&amp;gt; → &lt;b&gt; → <b>
        if "&" not in text:
            break
        text = html.unescape(text)
    return SPACE_RE.sub(" ", TAG_RE.sub(" ", text)).strip()


def _date(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip()
    try:
        when = parsedate_to_datetime(value)  # RFC 822, RSS
    except (TypeError, ValueError, IndexError):
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))  # RFC 3339, Atom
        except ValueError:
            return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _text(node: ET.Element | None) -> str:
    return "".join(node.itertext()).strip() if node is not None else ""


def _entries(root: ET.Element) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if root.tag == f"{ATOM}feed":
        for e in root.findall(f"{ATOM}entry"):
            links = e.findall(f"{ATOM}link")
            alternate = [x.get("href") for x in links if x.get("rel", "alternate") == "alternate"]
            link = next(iter(alternate), None) or next((x.get("href") for x in links), None)
            out.append({
                "guid": _text(e.find(f"{ATOM}id")) or link,
                "title": _text(e.find(f"{ATOM}title")),
                "link": link,
                "date": _text(e.find(f"{ATOM}updated")) or _text(e.find(f"{ATOM}published")),
                "summary": _text(e.find(f"{ATOM}summary")) or _text(e.find(f"{ATOM}content")),
            })  # fmt: skip
        return out
    channel = root.find("channel")
    items = (channel if channel is not None else root).findall("item")
    if not items:  # RSS 1.0 (RDF): items sit next to the channel
        items = [x for x in root if x.tag.endswith("}item") or x.tag == "item"]
    for item in items:

        def child(name: str, item: ET.Element = item) -> str:
            for x in item:
                if x.tag == name or x.tag.endswith("}" + name):
                    return _text(x)
            return ""

        link = child("link") or None
        out.append({
            "guid": child("guid") or link,
            "title": child("title"),
            "link": link,
            "date": child("pubDate") or _text(item.find(f"{DC}date")) or child("updated"),
            "summary": child("description") or _text(item.find(f"{CONTENT}encoded")),
        })  # fmt: skip
    return out


def parse_feed(
    raw: bytes, source_id: str, kind: Literal["advisory", "news"], max_entries: int
) -> tuple[list[Event], list[str]]:
    head = raw[:4096].lower()
    if b"<!entity" in head or b"<!entity" in raw.lower():
        raise SourceParseError("the feed declares XML entities: refused")
    try:
        root = ET.fromstring(raw)  # noqa: S314 - no entity declarations (checked above)
    except ET.ParseError as exc:
        raise SourceParseError(f"not XML: {exc}") from None
    notes: list[str] = []
    events: list[Event] = []
    seen: set[str] = set()
    ref_type = "news" if kind == "news" else "advisory"
    for entry in _entries(root)[:max_entries]:
        title = plain(entry["title"])
        link = (entry["link"] or "").strip() or None
        if link and not link.startswith(("https://", "http://")):
            link = None
        if not title or not (entry["guid"] or link):
            notes.append("an entry without a title or a link: skipped")
            continue
        summary = plain(entry["summary"])
        text = f"{title} {summary} {link or ''}"
        cves = list(dict.fromkeys(m.upper() for m in CVE_RE.findall(text)))
        if kind == "news" and not cves:
            continue  # news counts only when it names a CVE
        others = list(dict.fromkeys(VENDOR_IDS.findall(text)))
        guid = str(entry["guid"]).strip()
        if len(guid) > 300:
            guid = hashlib.sha256(guid.encode()).hexdigest()
        if guid in seen:
            notes.append(f"entry listed twice: {guid[:80]}")
            continue
        seen.add(guid)
        events.append(
            Event(
                source_id=source_id,
                guid=guid,
                kind=kind,
                title=title[:300],
                url=link,
                published_at=_date(entry["date"]),
                ids=cves + others,
                summary=(summary[:SUMMARY_MAX] + "…") if len(summary) > SUMMARY_MAX else (summary or None),
                references=[Reference(url=link, type=ref_type, source_id=source_id, title=title[:120])]
                if link
                else [],
            )
        )
    return events, notes


class RssSource(BaseSource):
    type = "rss"

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        got = fetch(
            client,
            [str(u) for u in self.config.urls],
            etag=state.etag,
            last_modified=state.last_modified,
            cached_url=state.last_url,
            headers={"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"},
        )
        if got.not_modified:
            return FetchResult(state=state, not_modified=True, url=got.url, notes=got.attempts)
        kind: Literal["advisory", "news"] = "news" if self.config.kind == "news" else "advisory"
        events, notes = parse_feed(got.body, self.id, kind, self.config.max_entries or DEFAULT_MAX_ENTRIES)
        new_state = SourceState(etag=got.etag, last_modified=got.last_modified, last_url=got.url)
        return FetchResult(events=events, state=new_state, url=got.url, notes=got.attempts + notes)
