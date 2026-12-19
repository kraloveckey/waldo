"""CVE Program list in CVE JSON 5 (``type: cvelist``), github.com/CVEProject/cvelistV5.

How it stays cheap: ``cves/deltaLog.json`` (about 30 MB, 30 days of changes) is ordered newest
first, so the source streams it and stops as soon as it reaches entries it has already processed –
typically ~100 KB per hour. Each changed record is then fetched individually from the raw
repository URL, which Waldo builds from the CVE ID itself (feed-supplied URLs are never followed).

Cursor (JSON in ``sources_state.cursor``): ``{"since": <fetchTime>, "retry": {<CVE>: <attempts>}}``.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx

from waldo.core.models import Affected, CvssScore, Event, Reference, RefType, VersionRange
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import DEFAULT_TIMEOUT, FetchError, fetch
from waldo.sources.jsonstream import JsonStreamError, iter_array
from waldo.sources.kev import GHSA_RE, normalize_ghsa

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
DEFAULT_BACKFILL = timedelta(hours=2)
DEFAULT_MAX_RECORDS = 2000
DELTA_LOG_MAX_BYTES = 64 * 1024 * 1024
RECORD_MAX_BYTES = 4 * 1024 * 1024
RECORD_WORKERS = 8
MAX_RETRIES = 3

CVSS_KEYS: dict[str, Literal["2.0", "3.0", "3.1", "4.0"]] = {
    "cvssV4_0": "4.0",
    "cvssV3_1": "3.1",
    "cvssV3_0": "3.0",
    "cvssV2_0": "2.0",
}
# Reference tag → type; the first tag in this order wins.
TAG_TYPES: list[tuple[str, RefType]] = [
    ("exploit", "exploit"),
    ("patch", "patch"),
    ("vendor-advisory", "advisory"),
    ("third-party-advisory", "advisory"),
    ("mitigation", "mitigation"),
    ("technical-description", "writeup"),
]


# ---------------------------------------------------------------- record URLs and cursor


def record_path(cve: str) -> str:
    """``CVE-2026-133476`` → ``2026/133xxx/CVE-2026-133476.json`` (repository layout)."""
    match = CVE_RE.match(cve)
    if not match:
        raise ValueError(f"invalid CVE id {cve!r}")
    year, number = match.group(1), int(match.group(2))
    return f"{year}/{number // 1000}xxx/{cve}.json"


@dataclass
class Cursor:
    since: datetime
    retry: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, raw: str | None, default_since: datetime) -> Cursor:
        if not raw:
            return cls(since=default_since)
        try:
            data = json.loads(raw)
            return cls(
                since=_ts(data["since"]), retry={str(k): int(v) for k, v in data.get("retry", {}).items()}
            )
        except (ValueError, KeyError, TypeError):
            return cls(since=default_since)

    def dump(self) -> str:
        return json.dumps({"since": self.since.isoformat(), "retry": self.retry}, sort_keys=True)


def _ts(value: Any) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# ---------------------------------------------------------------- delta log


@dataclass
class DeltaScan:
    changed: list[str]  # newest first, unique
    newest: datetime | None
    reached_cursor: bool
    truncated: int  # changes skipped because of max_records
    bytes_read: int
    notes: list[str]


def scan_delta_log(chunks: Any, since: datetime, max_records: int) -> DeltaScan:
    """Read newest-first delta entries until one is not newer than ``since``."""
    changed: dict[str, None] = {}
    newest: datetime | None = None
    truncated = 0
    notes: list[str] = []
    reached = False
    counter = {"bytes": 0}

    def counted() -> Any:
        for chunk in chunks:
            counter["bytes"] += len(chunk)
            if counter["bytes"] > DELTA_LOG_MAX_BYTES:
                raise SourceParseError(f"delta log exceeds {DELTA_LOG_MAX_BYTES} bytes")
            yield chunk

    try:
        for entry in iter_array(counted()):
            if not isinstance(entry, dict) or "fetchTime" not in entry:
                notes.append("delta entry without fetchTime skipped")
                continue
            fetched = _ts(entry["fetchTime"])
            if fetched <= since:
                reached = True
                break
            newest = newest or fetched
            for key in ("new", "updated"):
                for item in entry.get(key) or []:
                    cve = str(item.get("cveId", "")) if isinstance(item, dict) else ""
                    if not CVE_RE.match(cve) or cve in changed:
                        continue
                    if len(changed) >= max_records:
                        truncated += 1
                        continue
                    changed[cve] = None
    except JsonStreamError as exc:
        raise SourceParseError(f"delta log: {exc}") from None
    return DeltaScan(list(changed), newest, reached, truncated, counter["bytes"], notes)


# ---------------------------------------------------------------- record parsing


def _clean(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return None if not text or text.lower() in ("n/a", "unknown", "*") else text


def _english(items: list[dict[str, Any]]) -> str | None:
    for item in items:
        if str(item.get("lang", "")).lower().startswith("en") and item.get("value"):
            return str(item["value"]).strip()
    return str(items[0]["value"]).strip() if items and items[0].get("value") else None


def _cvss(metrics: list[dict[str, Any]], source: str) -> list[CvssScore]:
    out: list[CvssScore] = []
    for metric in metrics:
        for key, version in CVSS_KEYS.items():
            data = metric.get(key)
            if isinstance(data, dict) and isinstance(data.get("baseScore"), int | float):
                out.append(
                    CvssScore(
                        source=source,
                        version=version,
                        score=float(data["baseScore"]),
                        vector=data.get("vectorString"),
                        severity=data.get("baseSeverity"),
                    )
                )
    return out


def _ssvc(metrics: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for metric in metrics:
        other = metric.get("other")
        if isinstance(other, dict) and other.get("type") == "ssvc":
            for option in other.get("content", {}).get("options", []):
                if isinstance(option, dict):
                    out.update({str(k): str(v) for k, v in option.items()})
    return out


def _affected(items: list[dict[str, Any]]) -> list[Affected]:
    out: list[Affected] = []
    for item in items:
        versions = []
        for v in item.get("versions") or []:
            status = (
                v.get("status") if v.get("status") in ("affected", "unaffected", "unknown") else "unknown"
            )
            versions.append(
                VersionRange(
                    version=_clean(v.get("version")),
                    status=status,
                    less_than=_clean(v.get("lessThan")),
                    less_than_or_equal=_clean(v.get("lessThanOrEqual")),
                    version_type=v.get("versionType"),
                )
            )
        out.append(
            Affected(
                vendor=_clean(item.get("vendor")),
                product=_clean(item.get("product")),
                package=_clean(item.get("packageName")),
                purl=_clean(item.get("packageURL")),
                cpes=[str(c) for c in item.get("cpes") or [] if str(c).startswith("cpe:")],
                default_status=item.get("defaultStatus"),
                versions=versions,
            )
        )
    return out


def _references(items: list[dict[str, Any]], source_id: str, seen: set[str]) -> list[Reference]:
    out: list[Reference] = []
    for item in items:
        url = str(item.get("url", "")).strip()
        if not url.startswith(("https://", "http://")) or url in seen:
            continue
        seen.add(url)
        tags = [str(t) for t in item.get("tags") or []]
        ref_type: RefType = next((t for tag, t in TAG_TYPES if tag in tags), "other")
        out.append(Reference(url=url, type=ref_type, source_id=source_id, title=_clean(item.get("name"))))
    return out


def parse_record(doc: Any, source_id: str) -> Event | None:
    """CVE JSON 5 → Event. Returns None for REJECTED records. Raises SourceParseError if malformed."""
    if not isinstance(doc, dict) or not isinstance(doc.get("cveMetadata"), dict):
        raise SourceParseError("not a CVE JSON 5 record")
    meta = doc["cveMetadata"]
    cve = str(meta.get("cveId", ""))
    if not CVE_RE.match(cve):
        raise SourceParseError(f"invalid cveId {cve!r}")
    if meta.get("state") != "PUBLISHED":
        return None
    containers = doc.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = [a for a in containers.get("adp") or [] if isinstance(a, dict)]

    summary = _english(cna.get("descriptions") or [])
    affected = _affected(cna.get("affected") or [])
    cvss = _cvss(cna.get("metrics") or [], "cna")
    ssvc: dict[str, str] = {}
    seen: set[str] = set()
    refs = _references(cna.get("references") or [], source_id, seen)
    for adp in adps:
        name = str((adp.get("providerMetadata") or {}).get("shortName") or "adp")
        cvss += _cvss(adp.get("metrics") or [], f"adp:{name}")
        ssvc.update(_ssvc(adp.get("metrics") or []))
        affected += _affected(adp.get("affected") or [])
        refs += _references(adp.get("references") or [], source_id, seen)

    cwes = sorted(
        {
            str(d["cweId"])
            for pt in cna.get("problemTypes") or []
            for d in pt.get("descriptions") or []
            if str(d.get("cweId", "")).startswith("CWE-")
        }
    )
    ghsa = sorted({normalize_ghsa(m) for r in refs for m in GHSA_RE.findall(r.url)})
    first = next((a for a in affected if a.vendor or a.product), None)
    title = _clean(cna.get("title")) or (summary.split(". ")[0][:160] if summary else cve)
    published = meta.get("datePublished")
    return Event(
        source_id=source_id,
        guid=cve,
        kind="vuln",
        title=title,
        url=f"https://www.cve.org/CVERecord?id={cve}",
        published_at=_ts(published) if published else None,
        ids=[cve, *ghsa],
        cpes=sorted({c for a in affected for c in a.cpes}),
        purls=sorted({a.purl for a in affected if a.purl}),
        summary=summary[:4000] if summary else None,
        vendor=first.vendor if first else None,
        product=first.product if first else None,
        cvss=cvss,
        affected=affected,
        ssvc=ssvc,
        cwes=cwes,
        references=refs,
    )


# ---------------------------------------------------------------- source


class CvelistSource(BaseSource):
    type = "cvelist"

    @property
    def raw_base(self) -> str:
        return f"https://raw.githubusercontent.com/{self.config.repo}/main/cves/"

    def _delta_urls(self) -> list[str]:
        return list(self.config.urls) or [self.raw_base + "deltaLog.json"]

    def _scan(self, client: httpx.Client, since: datetime, max_records: int) -> tuple[DeltaScan, str]:
        attempts: list[str] = []
        for url in self._delta_urls():
            try:
                with client.stream("GET", url, timeout=DEFAULT_TIMEOUT, follow_redirects=True) as response:
                    if response.status_code != 200:
                        attempts.append(f"{url}: HTTP {response.status_code}")
                        continue
                    scan = scan_delta_log(response.iter_bytes(), since, max_records)
                    scan.notes[:0] = attempts
                    return scan, url
            except httpx.HTTPError as exc:
                attempts.append(f"{url}: {type(exc).__name__}")
        raise FetchError(attempts)

    def _fetch_record(self, client: httpx.Client, cve: str) -> tuple[str, Event | None, str | None]:
        try:
            got = fetch(client, [self.raw_base + record_path(cve)], max_bytes=RECORD_MAX_BYTES)
            return cve, parse_record(json.loads(got.body), self.id), None
        except (FetchError, SourceParseError, ValueError) as exc:
            return cve, None, str(exc)

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        now = datetime.now(UTC)
        backfill = self.config.backfill or DEFAULT_BACKFILL
        max_records = self.config.max_records or DEFAULT_MAX_RECORDS
        cursor = Cursor.load(state.cursor, default_since=now - backfill)

        scan, url = self._scan(client, cursor.since, max_records)
        notes = list(scan.notes)
        if not scan.reached_cursor:
            notes.append(
                f"delta log does not reach back to {cursor.since.isoformat()}; older changes may be missed"
            )
        if scan.truncated:
            notes.append(f"max_records={max_records} reached; {scan.truncated} older changes skipped")

        todo = list(dict.fromkeys([*scan.changed, *cursor.retry]))
        events: list[Event] = []
        retry: dict[str, int] = {}
        rejected = 0
        if todo:
            with ThreadPoolExecutor(max_workers=min(RECORD_WORKERS, len(todo))) as pool:
                for cve, event, error in pool.map(lambda c: self._fetch_record(client, c), todo):
                    if error is not None:
                        attempts = cursor.retry.get(cve, 0) + 1
                        if attempts < MAX_RETRIES:
                            retry[cve] = attempts
                        else:
                            notes.append(f"{cve}: giving up after {attempts} attempts: {error[:120]}")
                    elif event is None:
                        rejected += 1
                    else:
                        events.append(event)
        if retry:
            notes.append(f"{len(retry)} record(s) failed, will retry: {', '.join(sorted(retry)[:5])}")
        if rejected:
            notes.append(f"{rejected} rejected / reserved record(s) skipped")

        new_cursor = Cursor(since=scan.newest or cursor.since, retry=retry)
        return FetchResult(
            events=events,
            state=SourceState(cursor=new_cursor.dump(), last_url=url),
            url=url,
            notes=notes,
        )
