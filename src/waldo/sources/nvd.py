"""NVD API 2.0: CPE configurations, NVD's own CVSS and CWE for recently modified CVEs (ADR-030).

``GET /rest/json/cves/2.0?lastModStartDate=…&lastModEndDate=…&startIndex=…`` (at most 120 days per
window, 500 records per page). The cursor remembers the window and the index inside it, so a run
that stops at ``max_records`` continues where it stopped; until the windows reach the present the
source reports a backlog and its runs count as history (ADR-026, ADR-029).

NVD adds what CNA records often lack: CPE match criteria with version ranges (matched against
``match.cpe``), its own CVSS (source ``nvd``, ranked last) and CWE, and typed references (Patch,
Vendor Advisory, Exploit, Mitigation). Rejected CVEs are skipped. Rate limits: 5 requests per 30 s
without a key, 50 with one (``auth.api_key``).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import httpx

from waldo.core.models import Affected, CvssScore, Event, Reference, RefType, VersionRange
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 500  # a page of 2000 CVEs with all CPE criteria runs to tens of MB
DEFAULT_MAX_MB = 64  # per page
MAX_WINDOW = timedelta(days=120)  # the API refuses longer lastMod ranges
DEFAULT_BACKFILL = timedelta(days=14)
DEFAULT_MAX_RECORDS = 20000
PAUSE_WITH_KEY = 0.7  # 50 requests per 30 s
PAUSE_WITHOUT_KEY = 6.5  # 5 requests per 30 s
CAUGHT_UP = timedelta(hours=1)
EXPLICIT_VERSIONS_SHOWN = 3  # PAN-OS lists hundreds of single versions; the message needs a summary

REF_TAGS: list[tuple[str, RefType]] = [
    ("Exploit", "exploit"),
    ("Patch", "patch"),
    ("Mitigation", "mitigation"),
    ("Vendor Advisory", "advisory"),
    ("Third Party Advisory", "advisory"),
    ("US Government Resource", "advisory"),
]


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _cvss(cve: dict[str, Any]) -> list[CvssScore]:
    """NVD's own scores only (``nvd@nist.gov``); the CNA's come from cvelist."""
    scores: list[CvssScore] = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in (cve.get("metrics") or {}).get(key) or []:
            data = metric.get("cvssData") or {}
            if metric.get("source") != "nvd@nist.gov" or data.get("baseScore") is None:
                continue
            try:
                scores.append(CvssScore(
                    source="nvd", version=str(data.get("version") or key[-2] + "." + key[-1]),
                    score=float(data["baseScore"]), vector=data.get("vectorString"),
                ))  # fmt: skip
            except (TypeError, ValueError):
                continue
    return scores


def _cwes(cve: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = str(desc.get("value", ""))
            if re.match(r"^CWE-\d+$", value) and value not in found:
                found.append(value)
    return found


def _cpe_parts(criteria: str) -> tuple[str, str, str] | None:
    """``cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:h1:…`` → (vendor, product, version)."""
    parts = criteria.split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    return parts[3], parts[4], parts[5]


def _affected(cve: dict[str, Any]) -> tuple[list[Affected], list[str]]:
    """One affected entry per vendor:product with its ranges; long lists of single versions shortened."""
    by_product: dict[tuple[str, str], Affected] = {}
    singles: dict[tuple[str, str], list[str]] = {}
    cpes: list[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")
                if not match.get("vulnerable") or not isinstance(criteria, str):
                    continue
                parts = _cpe_parts(criteria)
                if parts is None:
                    continue
                vendor, product, version = parts
                if criteria not in cpes:
                    cpes.append(criteria)
                key = (vendor, product)
                entry = by_product.setdefault(key, Affected(
                    vendor=vendor, product=product.replace("_", " "), cpes=[], default_status="unaffected",
                ))  # fmt: skip
                if criteria not in entry.cpes:
                    entry.cpes.append(criteria)
                start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                end_ex, end_in = match.get("versionEndExcluding"), match.get("versionEndIncluding")
                if start or end_ex or end_in:
                    entry.versions.append(VersionRange(
                        version=start or "0", less_than=end_ex, less_than_or_equal=end_in,
                        status="affected", version_type="cpe",
                    ))  # fmt: skip
                elif version not in ("*", "-", ""):
                    singles.setdefault(key, []).append(version)
                else:
                    entry.default_status = "affected"  # every version
    for key, versions in singles.items():
        entry = by_product[key]
        unique = list(dict.fromkeys(versions))
        if len(unique) <= EXPLICIT_VERSIONS_SHOWN:
            entry.versions += [
                VersionRange(version=v, less_than_or_equal=v, status="affected", version_type="cpe")
                for v in unique
            ]
        else:  # "10.2.0 … 11.1.2" – NVD lists every build one by one
            entry.versions.append(VersionRange(
                version=unique[0], less_than_or_equal=unique[-1], status="affected", version_type="cpe",
            ))  # fmt: skip
    return list(by_product.values()), cpes


def _refs(cve: dict[str, Any], source_id: str) -> list[Reference]:
    refs: list[Reference] = []
    for ref in cve.get("references") or []:
        url = ref.get("url")
        if not isinstance(url, str) or not url.startswith("http"):
            continue
        tags = ref.get("tags") or []
        kind = next((t for tag, t in REF_TAGS if tag in tags), "other")
        if all(r.url != url for r in refs):
            refs.append(Reference(url=url, type=kind, source_id=source_id))
    return refs


def to_event(cve: dict[str, Any], source_id: str) -> Event | None:
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not cve_id.startswith("CVE-") or cve.get("vulnStatus") == "Rejected":
        return None
    description = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
    affected, cpes = _affected(cve)
    first = (description or cve_id).split(". ")[0]
    title = first if len(first) <= 200 else first[:199].rsplit(" ", 1)[0] + "…"
    return Event(
        source_id=source_id,
        guid=cve_id,
        kind="vuln",
        title=title,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        published_at=_ts(cve.get("published")),
        ids=[cve_id],
        cpes=cpes,
        summary=description,
        cvss=_cvss(cve),
        affected=affected,
        cwes=_cwes(cve),
        references=_refs(cve, source_id),
    )


def _cursor(state: SourceState) -> dict[str, Any] | None:
    try:
        value = json.loads(state.cursor) if state.cursor else None
    except ValueError:
        return None
    return value if isinstance(value, dict) and "start" in value else None


class NvdSource(BaseSource):
    type = "nvd"
    sleep: Callable[[float], None] = staticmethod(time.sleep)  # replaced in tests

    def headers(self) -> dict[str, str]:
        key = self.config.auth.get("api_key")
        return {"apiKey": key.get_secret_value()} if key is not None and key.get_secret_value() else {}

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        now = datetime.now(UTC)
        cursor = _cursor(state)
        start = _ts(cursor["start"]) if cursor else None
        start = start or now - (self.config.backfill or DEFAULT_BACKFILL)
        end = min(start + MAX_WINDOW, now)
        index = int(cursor.get("index", 0)) if cursor and _ts(cursor.get("end")) == end else 0
        base = str(self.config.urls[0]) if self.config.urls else API
        headers = self.headers()
        pause = PAUSE_WITH_KEY if headers else PAUSE_WITHOUT_KEY
        limit = self.config.max_records or DEFAULT_MAX_RECORDS
        events: list[Event] = []
        read, total, first = 0, None, True
        while read < limit and (total is None or index < total):
            if not first:
                self.sleep(pause)
            first = False
            query = {"lastModStartDate": _iso(start), "lastModEndDate": _iso(end),
                     "resultsPerPage": str(PAGE), "startIndex": str(index)}  # fmt: skip
            got = fetch(
                client, [f"{base}?{urlencode(query)}"], headers=headers,
                max_bytes=(self.config.max_mb or DEFAULT_MAX_MB) * 1024 * 1024,
            )  # fmt: skip
            try:
                page = json.loads(got.body)
                total = int(page["totalResults"])
                items = page.get("vulnerabilities") or []
            except (ValueError, KeyError, TypeError) as exc:
                raise SourceParseError(f"unexpected NVD response: {exc}") from exc
            for item in items:
                if isinstance(item, dict) and (event := to_event(item.get("cve") or {}, self.id)):
                    events.append(event)
            read += len(items)
            index += len(items)
            if not items:
                break
        done = total is not None and index >= total
        if done:
            # window finished: the next one starts at its end (and runs up to "now" next time)
            new_cursor = {"start": _iso(end), "end": None, "index": 0}
        else:
            new_cursor = {"start": _iso(start), "end": _iso(end), "index": index}
        backlog = not done or now - end > CAUGHT_UP
        notes = [] if not backlog else [f"history up to {end.date().isoformat()}; the rest follows next run"]
        return FetchResult(
            events=events,
            state=SourceState(cursor=json.dumps(new_cursor)),
            url=base,
            notes=notes,
            backlog=backlog,
        )
