"""VulnCheck KEV: exploited vulnerabilities beyond CISA's catalogue (ADR-073).

VulnCheck's community KEV holds every CVE in CISA KEV and many more reported exploited, each with
the public reports it rests on and VulnCheck's own exploit database (XDB) entries. Free with a
community account; the key goes in ``auth.api_key`` (``${VULNCHECK_API_KEY}``). VulnCheck asks for
attribution: messages name "VulnCheck KEV" as the source of the signal.

``GET /v3/index/vulncheck-kev`` pages through the catalogue; after the first run only entries
changed since the last run are asked (``lastModStartDate``). One event per CVE, kind ``intel``:
the exploited signal (SSVC Exploitation: active), the reports as references, XDB entries as
exploit links – never a threat by itself.
"""

from __future__ import annotations

import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import FetchError

DEFAULT_URL = "https://api.vulncheck.com/v3"
LIMIT = 100
MAX_PAGES = 80
MAX_REPORTS = 5


def _date(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def to_events(entries: list[Any], source_id: str) -> list[Event]:
    events: list[Event] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cves = [str(c).upper() for c in entry.get("cve") or [] if str(c).upper().startswith("CVE-")]
        if not cves:
            continue
        added = _date(entry.get("date_added"))
        refs: list[Reference] = []
        for report in (entry.get("vulncheck_reported_exploitation") or [])[:MAX_REPORTS]:
            if isinstance(report, dict) and str(report.get("url", "")).startswith("https://"):
                refs.append(Reference(url=str(report["url"]), type="news", source_id=source_id,
                                      title="Reported exploitation (VulnCheck KEV)"))  # fmt: skip
        for xdb in entry.get("vulncheck_xdb") or []:
            if isinstance(xdb, dict) and str(xdb.get("xdb_url", "")).startswith("https://"):
                kind = xdb.get("exploit_type") or "exploit"
                refs.append(Reference(url=str(xdb["xdb_url"]), type="exploit", source_id=source_id,
                                      title=f"VulnCheck XDB: {kind}"))  # fmt: skip
        ransomware = str(entry.get("knownRansomwareCampaignUse") or "").lower() == "known"
        when = f", added {added.date().isoformat()}" if added else ""
        for cve in cves:
            events.append(Event(
                source_id=source_id, guid=cve, kind="intel",
                title=f"{cve}: exploited (VulnCheck KEV)",
                url=f"https://vulncheck.com/browse/cve/{cve}",
                published_at=added, ids=[cve],
                summary=f"Exploited: VulnCheck KEV{when}" + ("; ransomware use." if ransomware else "."),
                vendor=entry.get("vendorProject") or None, product=entry.get("product") or None,
                ssvc={"Exploitation": "active"}, references=refs,
            ))  # fmt: skip
    return events


class VulncheckKevSource(BaseSource):
    type = "vulncheck_kev"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.pause = 0.5

    @property
    def base(self) -> str:
        return str(self.config.urls[0]).rstrip("/") if self.config.urls else DEFAULT_URL

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        key = self.config.auth.get("api_key")
        token = key.get_secret_value() if key else ""
        if not token:
            raise FetchError(["VulnCheck: no api key (auth.api_key, VULNCHECK_API_KEY in .env)"])
        params: dict[str, Any] = {"limit": LIMIT}
        if state.cursor:  # changed since the last run, with a day of overlap
            since = (_date(state.cursor) or datetime.now(UTC)) - timedelta(days=1)
            params["lastModStartDate"] = since.date().isoformat()
        started = datetime.now(UTC)
        entries: list[Any] = []
        pages = 1
        for page in range(1, MAX_PAGES + 1):
            try:
                r = client.get(f"{self.base}/index/vulncheck-kev", params=params | {"page": page},
                               headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                               timeout=60.0)  # fmt: skip
                if r.status_code == 401:
                    raise FetchError(["VulnCheck: the api key is wrong"])
                r.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise FetchError([f"VulnCheck: HTTP {exc.response.status_code}"]) from None
            except httpx.HTTPError as exc:
                raise FetchError([f"VulnCheck: {type(exc).__name__}"]) from None
            try:
                data = r.json()
            except ValueError:
                raise SourceParseError("VulnCheck: not JSON") from None
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                raise SourceParseError("VulnCheck: no data")
            entries += data["data"]
            meta = data["_meta"] if isinstance(data.get("_meta"), dict) else {}
            total_pages = str(meta.get("total_pages", "1"))
            pages = int(total_pages) if total_pages.isdigit() else 1
            if page >= pages or not data["data"]:
                break
            time.sleep(self.pause)
        events = to_events(entries, self.config.id)
        note = f"{len(entries)} entries, {min(pages, MAX_PAGES)} page(s)"
        url = f"{self.base}/index/vulncheck-kev"
        state = replace(state, cursor=started.isoformat())
        return FetchResult(state=state, url=url, events=events, notes=[note])
