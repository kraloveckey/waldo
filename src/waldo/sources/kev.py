"""CISA Known Exploited Vulnerabilities catalog (``type: kev``).

The catalog is one JSON document with every entry; it is re-read when it changes and the collector
decides which entries are new or updated. Feed: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
(official mirror: github.com/cisagov/kev-data).
"""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime
from typing import Any

import httpx

from waldo.core.models import Event, KevFacts, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)
URL_RE = re.compile(r"https?://\S+")
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# Notes that CISA repeats on every entry (directive and triage guidance) – not about the CVE.
BOILERPLATE_LABELS = ("bod ", "forensics triage")
BOILERPLATE_HOSTS = ("cisa.gov/news-events/directives/",)


def normalize_ghsa(value: str) -> str:
    """GHSA IDs are case-insensitive; canonical form is ``GHSA-xxxx-xxxx-xxxx`` with lowercase groups."""
    _, *groups = value.split("-")
    return "GHSA-" + "-".join(g.lower() for g in groups)


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _references(notes: str, cve: str, source_id: str) -> list[Reference]:
    refs: list[Reference] = []
    seen: set[str] = set()
    for part in notes.split(" ; "):
        part = part.strip()
        match = URL_RE.search(part)
        if not match:
            continue
        url = match.group(0).rstrip(".,;)")
        label = part[: match.start()].strip().rstrip(":").strip()
        if label.lower().startswith(BOILERPLATE_LABELS) or any(h in url for h in BOILERPLATE_HOSTS):
            continue
        if url in seen:
            continue
        seen.add(url)
        if "nvd.nist.gov" in url:
            title = "NVD"
        elif GHSA_RE.search(url) and "github.com" in url:
            title = "GitHub advisory"
        else:
            title = label or "Vendor advisory"
        refs.append(Reference(url=url, type="advisory", source_id=source_id, title=title))
    refs.append(
        Reference(
            url=f"{KEV_CATALOG_URL}?search_api_fulltext={cve}",
            type="advisory",
            source_id=source_id,
            title="CISA KEV",
        )
    )
    return refs


def parse_catalog(raw: bytes, source_id: str) -> tuple[list[Event], str | None, list[str]]:
    """Return (events, catalogVersion, notes). Raises SourceParseError on a malformed document."""
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SourceParseError(f"not JSON: {exc}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise SourceParseError("missing 'vulnerabilities' list")

    notes: list[str] = []
    events: list[Event] = []
    for idx, item in enumerate(doc["vulnerabilities"]):
        if not isinstance(item, dict):
            notes.append(f"entry {idx}: not an object")
            continue
        cve = str(item.get("cveID", "")).strip().upper()
        if not CVE_RE.match(cve):
            notes.append(f"entry {idx}: invalid cveID {item.get('cveID')!r}")
            continue
        added = _parse_date(item.get("dateAdded"))
        if added is None:
            notes.append(f"{cve}: invalid dateAdded")
            continue
        note_text = str(item.get("notes") or "")
        refs = _references(note_text, cve, source_id)
        ghsa = sorted({normalize_ghsa(m) for m in GHSA_RE.findall(note_text)})
        vendor = str(item.get("vendorProject") or "").strip() or None
        product = str(item.get("product") or "").strip() or None
        name = str(item.get("vulnerabilityName") or "").strip()
        primary = next((r.url for r in refs if r.title not in ("NVD", "CISA KEV")), None)
        events.append(
            Event(
                source_id=source_id,
                guid=cve,
                kind="vuln",
                title=name or f"{vendor or ''} {product or ''} {cve}".strip(),
                url=primary or f"https://nvd.nist.gov/vuln/detail/{cve}",
                published_at=datetime.combine(added, datetime.min.time(), tzinfo=UTC),
                ids=[cve, *ghsa],
                summary=str(item.get("shortDescription") or "").strip() or None,
                vendor=vendor,
                product=product,
                kev=KevFacts(
                    date_added=added,
                    due_date=_parse_date(item.get("dueDate")),
                    ransomware=str(item.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
                    required_action=str(item.get("requiredAction") or "").strip() or None,
                    vulnerability_name=name or None,
                    cwes=[str(c) for c in item.get("cwes") or [] if str(c).startswith("CWE-")],
                ),
                references=refs,
            )
        )
    declared = doc.get("count")
    if isinstance(declared, int) and declared != len(doc["vulnerabilities"]):
        notes.append(f"catalog count {declared} != entries {len(doc['vulnerabilities'])}")
    version = doc.get("catalogVersion")
    return events, str(version) if version else None, notes


class KevSource(BaseSource):
    type = "kev"

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        got = fetch(
            client,
            list(self.config.urls),
            etag=state.etag,
            last_modified=state.last_modified,
            cached_url=state.last_url,
        )
        if got.not_modified:
            return FetchResult(state=state, not_modified=True, url=got.url, notes=got.attempts)
        events, version, notes = parse_catalog(got.body, self.id)
        new_state = SourceState(
            cursor=version, etag=got.etag, last_modified=got.last_modified, last_url=got.url
        )
        return FetchResult(events=events, state=new_state, url=got.url, notes=got.attempts + notes)
