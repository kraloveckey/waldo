"""ENISA EUVD: vulnerabilities the EU reports as exploited (ADR-073).

The European Vulnerability Database (``euvd.enisa.europa.eu``) marks a record exploited when the EU
KEV catalogue (EU CSIRTs) or CISA's KEV says so, with the date exploitation was first seen. No
account, no key. The API is slow and pages small; the exploited set is a few thousand records, so
every run reads it whole (``exploited=true``, 100 a page) and the collector keeps what changed.

Each record names its CVE among ``aliases`` (a newline-separated string). One event per CVE:
kind ``intel`` – it adds the exploited signal (SSVC Exploitation: active) to a CVE Waldo already
knows, and never creates a threat by itself.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import FetchError

DEFAULT_URL = "https://euvdservices.enisa.europa.eu/api"
PAGE = 100
MAX_PAGES = 60
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
DATE_FORMATS = ("%b %d, %Y, %I:%M:%S %p", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d")


def parse_date(value: Any) -> datetime | None:
    """EUVD writes "Apr 9, 2025, 12:00:00 AM"; ISO is accepted too."""
    text = str(value or "").strip().replace("\u202f", " ")
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _names(item: dict[str, Any], key: str, inner: str) -> list[str]:
    out = []
    for entry in item.get(key) or []:
        if isinstance(entry, dict) and isinstance(entry.get(inner), dict) and entry[inner].get("name"):
            out.append(str(entry[inner]["name"]))
    return out


def to_events(items: list[Any], source_id: str) -> list[Event]:
    events: list[Event] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        cves = sorted({c.upper() for c in CVE_RE.findall(str(item.get("aliases") or ""))})
        if not cves:
            continue
        euvd_id = str(item["id"])
        since = parse_date(item.get("exploitedSince"))
        vendor = next(iter(_names(item, "enisaIdVendor", "vendor")), None)
        product = next(iter(_names(item, "enisaIdProduct", "product")), None)
        when = f", since {since.date().isoformat()}" if since else ""
        url = f"https://euvd.enisa.europa.eu/vulnerability/{euvd_id}"
        for cve in cves:
            events.append(Event(
                source_id=source_id, guid=f"{euvd_id}:{cve}", kind="intel",
                title=f"{cve}: exploited ({euvd_id}, ENISA EUVD)", url=url,
                published_at=since or parse_date(item.get("datePublished")), ids=[cve, euvd_id],
                summary=f"Exploited: ENISA EUVD{when}.", vendor=vendor, product=product,
                ssvc={"Exploitation": "active"},
                references=[Reference(url=url, type="advisory", source_id=source_id, title=euvd_id)],
            ))  # fmt: skip
    return events


class EuvdSource(BaseSource):
    type = "euvd"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.pause = 1.0  # the service is slow and rate-limits bursts

    @property
    def base(self) -> str:
        return str(self.config.urls[0]).rstrip("/") if self.config.urls else DEFAULT_URL

    def _page(self, client: httpx.Client, page: int) -> dict[str, Any]:
        params: dict[str, str | int] = {"exploited": "true", "page": page, "size": PAGE}
        try:
            r = client.get(f"{self.base}/search", params=params, headers={"Accept": "application/json"},
                           timeout=60.0)  # fmt: skip
            if r.status_code == 404:  # older deployments answer the same query here
                r = client.get(f"{self.base}/vulnerabilities", params=params,
                               headers={"Accept": "application/json"}, timeout=60.0)  # fmt: skip
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise FetchError([f"EUVD: HTTP {exc.response.status_code}"]) from None
        except httpx.HTTPError as exc:
            raise FetchError([f"EUVD: {type(exc).__name__}"]) from None
        try:
            data = r.json()
        except ValueError:
            raise SourceParseError("EUVD: not JSON") from None
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise SourceParseError("EUVD: no items")
        return data

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        items: list[Any] = []
        total = None
        for page in range(MAX_PAGES):
            data = self._page(client, page)
            items += data["items"]
            total = data.get("total") if isinstance(data.get("total"), int) else total
            if not data["items"] or (total is not None and len(items) >= total):
                break
            time.sleep(self.pause)
        events = to_events(items, self.config.id)
        note = f"{len(items)} exploited records" + (f" of {total}" if total else "")
        return FetchResult(state=state, url=f"{self.base}/search?exploited=true", events=events, notes=[note])
