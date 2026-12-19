"""CIRCL Vulnerability-Lookup sightings (ADR-068): who saw a vulnerability exploited, or a PoC published.

``GET {url}/sighting/?type=…&date_from=YYYY-MM-DD&page=…&per_page=…`` on the public instance
(vulnerability.circl.lu, no account for reading). Sightings come from Shadowserver honeypots, MISP
communities, KEV catalogues, the Fediverse and others. Two types are read:

* ``exploited`` – someone observed it exploited: the threat's exploitation becomes *active* (SSVC),
  so a match is "source reports active exploitation" and the fleet gets the exploited signal;
* ``published-proof-of-concept`` – a public PoC exists: exploit maturity *poc*, with the PoC's link.

Who reported a sighting matters: CIRCL also collects claims from Telegram channels and social media,
hacktivists among them. Only trusted reporters count (``TRUSTED_EXPLOITED``: Shadowserver honeypots,
CIRCL's known-exploited catalogue), and a PoC only with a link to the code on GitHub or GitLab. The
rest is left out (ADR-068).

``seen`` (mentioned somewhere) is not read: it says nothing about exploitation and is noisy.

One event per vulnerability and type; later sightings update it. The cursor is the last day read,
read again on the next run because a day fills up over time. A CIRCL event names no product, so it
never matches a watch item by itself: it only strengthens threats other sources describe.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import FetchError

ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$", re.IGNORECASE)
TYPES = {"exploited": ("active", "seen exploited"), "published-proof-of-concept": ("poc", "public PoC")}
PER_PAGE = 100
MAX_PAGES = 30  # per type and run: 3000 sightings
FIRST_LOOKBACK = timedelta(days=30)
MAX_SOURCES = 5
TRUSTED_EXPLOITED = (
    ("The Shadowserver (honeypot/exploited-vulnerabilities)", "Shadowserver honeypots"),
    ("/known-exploited-vulnerabilities-catalog/", "CIRCL known-exploited catalogue"),
)
POC_HOSTS = ("https://github.com/", "https://gitlab.com/")


def trusted(sighting: dict[str, Any]) -> str | None:
    """Who vouches for this sighting, in words; None when nobody we trust does."""
    source = str(sighting.get("source") or "")
    kind = str(sighting.get("type") or "").lower()
    if kind == "exploited":
        return next((name for marker, name in TRUSTED_EXPLOITED if marker in source), None)
    if kind == "published-proof-of-concept" and source.startswith(POC_HOSTS):
        return "public PoC"
    return None


def _ident(value: Any) -> str | None:
    text = str(value or "").strip()
    if not ID_RE.match(text):
        return None
    return text.upper() if text.upper().startswith("CVE-") else text


def _when(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def to_events(sightings: list[dict[str, Any]], source_id: str) -> list[Event]:
    """Sightings of one or more types → one event per vulnerability and type."""
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for s in sightings:
        kind, ident = str(s.get("type") or "").lower(), _ident(s.get("vulnerability"))
        if kind in TYPES and ident and trusted(s):
            grouped.setdefault((ident, kind), []).append(s)
    events = []
    for (ident, kind), items in sorted(grouped.items()):
        exploitation, label = TYPES[kind]
        dates = [d for d in (_when(s.get("creation_timestamp")) for s in items) if d]
        links = list(dict.fromkeys(
            str(s.get("source")) for s in items if str(s.get("source") or "").startswith(("https://", "http://"))
        ))[:MAX_SOURCES]  # fmt: skip
        references = [
            Reference(
                url=link,
                type="poc" if kind == "published-proof-of-concept" else "other",
                source_id=source_id,
                title=f"CIRCL sighting: {label}",
            )
            for link in links
        ]
        who = sorted({w for w in (trusted(s) for s in items) if w})
        events.append(
            Event(
                source_id=source_id,
                guid=f"{ident}:{kind}",
                kind="intel",
                title=f"{ident}: {label} (CIRCL sightings)",
                url=f"https://vulnerability.circl.lu/vuln/{ident.lower()}",
                published_at=min(dates) if dates else None,
                ids=[ident],
                summary=f"{label.capitalize()}: {', '.join(who)} (CIRCL Vulnerability-Lookup).",
                ssvc={"Exploitation": exploitation},
                references=references,
            )
        )
    return events


class CirclSource(BaseSource):
    type = "circl"

    def _page(
        self, client: httpx.Client, base: str, kind: str, since: str, page: int
    ) -> list[dict[str, Any]]:
        try:
            r = client.get(
                f"{base}/sighting/",
                params={"type": kind, "date_from": since, "page": page, "per_page": PER_PAGE},
                headers={"Accept": "application/json"},
                timeout=30.0,
            )
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise FetchError([f"CIRCL sightings: HTTP {exc.response.status_code}"]) from None
        except httpx.HTTPError as exc:
            raise FetchError([f"CIRCL sightings: {type(exc).__name__}"]) from None
        try:
            data = r.json()
        except ValueError:
            raise SourceParseError("CIRCL sightings: not JSON") from None
        rows = data.get("data") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise SourceParseError("CIRCL sightings: no data list")
        return [x for x in rows if isinstance(x, dict)]

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        now = datetime.now(UTC)
        base = (
            str(self.config.urls[0]).rstrip("/") if self.config.urls else "https://vulnerability.circl.lu/api"
        )
        since = state.cursor or (now - FIRST_LOOKBACK).date().isoformat()
        sightings: list[dict[str, Any]] = []
        notes = []
        for kind in TYPES:
            got = 0
            for page in range(1, MAX_PAGES + 1):
                rows = self._page(client, base, kind, since, page)
                sightings += rows
                got += len(rows)
                if len(rows) < PER_PAGE:
                    break
            notes.append(f"{got} {kind} since {since}")
        events = to_events(sightings, self.id)
        return FetchResult(
            events=events,
            state=SourceState(cursor=now.date().isoformat()),
            url=f"{base}/sighting/",
            notes=[", ".join(notes) + f"; {len(events)} vulnerabilities"],
        )
