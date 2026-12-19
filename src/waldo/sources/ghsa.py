"""GitHub Advisory Database: reviewed advisories through the REST API (ADR-029).

``GET /advisories?type=reviewed&sort=updated&direction=asc&updated=>=DATE``, 100 per page, cursor
pages through the ``Link`` header. The cursor is the day of the last ``updated_at`` read; re-reading
that day is harmless, the collector drops unchanged events by content hash.

Each advisory becomes one event: GHSA and CVE ids, package URLs (matched against ``match.purl``),
affected ranges with the first patched version, CVSS v3/v4 with vectors, CWEs and references.
Withdrawn advisories are skipped. A token (``auth.github_token``, no permissions needed) raises the
rate limit from 60 to 5000 requests an hour.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from waldo.core.models import Affected, CvssScore, Event, Reference, RefType, VersionRange
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

API = "https://api.github.com/advisories"
DEFAULT_BACKFILL = timedelta(days=365)
DEFAULT_MAX_RECORDS = 3000  # 30 pages a run; the rest follows next run, the cursor moves forward
NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
GHSA_RE = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$")

# GitHub ecosystem → purl type (https://github.com/package-url/purl-spec)
PURL_TYPES = {
    "npm": "npm", "pip": "pypi", "maven": "maven", "nuget": "nuget", "composer": "composer",
    "go": "golang", "rust": "cargo", "rubygems": "gem", "erlang": "hex", "pub": "pub",
    "swift": "swift", "actions": "githubactions",
}  # fmt: skip

REF_TYPES: list[tuple[re.Pattern[str], RefType]] = [
    (re.compile(r"/commit/|/pull/\d+|/compare/|/releases/tag/", re.I), "patch"),
    (re.compile(r"/security/advisories/|/advisories/GHSA-|nvd\.nist\.gov|cve\.org", re.I), "advisory"),
    (re.compile(r"exploit-db\.com|packetstorm", re.I), "exploit"),
]


def purl(ecosystem: str, name: str) -> str | None:
    """``maven``, ``org.keycloak:keycloak-services`` → ``pkg:maven/org.keycloak/keycloak-services``."""
    kind = PURL_TYPES.get(ecosystem.lower())
    if not kind or not name:
        return None
    if kind == "maven":
        name = name.replace(":", "/", 1)
    elif kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif kind == "npm" and name.startswith("@"):
        name = "%40" + name[1:]
    elif kind == "nuget":
        name = name.lower()
    return f"pkg:{kind}/{name}"


def parse_range(text: str | None, patched: str | None) -> VersionRange:
    """``">= 2.0, < 2.4.1"`` → version 2.0, less_than 2.4.1; ``"= 1.2"`` → that version only.

    Without an upper bound the first patched version closes the range.
    """
    rng = VersionRange(status="affected", version="0")
    for part in (p.strip() for p in (text or "").split(",")):
        found = re.match(r"^(>=|>|<=|<|=)\s*(\S+)$", part)
        if not found:
            continue
        op, ver = found.groups()
        if op in (">=", ">"):
            rng.version = ver
        elif op == "<":
            rng.less_than = ver
        elif op == "<=":
            rng.less_than_or_equal = ver
        elif op == "=":
            rng.version, rng.less_than_or_equal = ver, ver
    if patched and not rng.less_than and not rng.less_than_or_equal:
        rng.less_than = patched
    return rng


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _cvss(adv: dict[str, Any]) -> list[CvssScore]:
    scores: list[CvssScore] = []
    severities = adv.get("cvss_severities") or {}
    found = [severities.get("cvss_v4"), severities.get("cvss_v3")]
    if not any(found):
        found = [adv.get("cvss")]  # older responses: one "cvss" object
    for item in found:
        if not isinstance(item, dict) or not item.get("score"):
            continue
        vector = item.get("vector_string") or None
        version = "4.0" if vector and vector.startswith("CVSS:4.0") else (
            vector.split("/", 1)[0].removeprefix("CVSS:") if vector and vector.startswith("CVSS:") else "3.1"
        )  # fmt: skip
        try:
            scores.append(
                CvssScore(source="ghsa", version=version, score=float(item["score"]), vector=vector)
            )
        except (TypeError, ValueError):
            continue
    return scores


def _summary(description: str | None) -> str | None:
    """The first paragraph of the markdown description, without headings."""
    if not description:
        return None
    for block in re.split(r"\n\s*\n", description.strip()):
        text = re.sub(r"^#+\s*", "", block.strip())
        if text and not re.match(r"^(impact|patches|workarounds|references|details|summary)$", text, re.I):
            return re.sub(r"\s+", " ", text)[:2000]
    return None


def to_event(adv: dict[str, Any], source_id: str) -> Event | None:
    ghsa = adv.get("ghsa_id")
    if not isinstance(ghsa, str) or not GHSA_RE.match(ghsa) or adv.get("withdrawn_at"):
        return None
    ids = [ghsa]
    for ident in [adv.get("cve_id")] + [
        i.get("value") for i in adv.get("identifiers") or [] if isinstance(i, dict)
    ]:
        if isinstance(ident, str) and CVE_RE.match(ident) and ident not in ids:
            ids.append(ident)

    affected: list[Affected] = []
    purls: list[str] = []
    for vuln in adv.get("vulnerabilities") or []:
        pkg = (vuln or {}).get("package") or {}
        name, eco = pkg.get("name"), pkg.get("ecosystem")
        if not isinstance(name, str) or not isinstance(eco, str):
            continue
        p = purl(eco, name)
        if p and p not in purls:
            purls.append(p)
        rng = parse_range(vuln.get("vulnerable_version_range"), vuln.get("first_patched_version"))
        rng.version_type = eco.lower()
        affected.append(Affected(package=name, purl=p, default_status="unaffected", versions=[rng]))

    refs: list[Reference] = []
    for url in adv.get("references") or []:
        if isinstance(url, str) and url.startswith("http"):
            kind = next((t for pattern, t in REF_TYPES if pattern.search(url)), "other")
            refs.append(Reference(url=url, type=kind, source_id=source_id))
    cwes = [
        c["cwe_id"]
        for c in adv.get("cwes") or []
        if isinstance(c, dict) and str(c.get("cwe_id", "")).startswith("CWE-")
    ]
    return Event(
        source_id=source_id,
        guid=ghsa,
        kind="vuln",
        title=(adv.get("summary") or ghsa).strip(),
        url=adv.get("html_url") or f"https://github.com/advisories/{ghsa}",
        published_at=_ts(adv.get("published_at")),
        ids=ids,
        purls=purls,
        summary=_summary(adv.get("description")),
        cvss=_cvss(adv),
        affected=affected,
        cwes=cwes,
        references=refs,
    )


def first_url(since: datetime, base: str = API) -> str:
    query = {
        "type": "reviewed", "sort": "updated", "direction": "asc", "per_page": "100",
        "updated": f">={since.date().isoformat()}",
    }  # fmt: skip
    return f"{base}?{urlencode(query, quote_via=quote, safe='>=')}"


class GhsaSource(BaseSource):
    type = "ghsa"

    def headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = self.config.auth.get("github_token")
        if token is not None and token.get_secret_value():
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        return headers

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        now = datetime.now(UTC)
        since = _ts(state.cursor) or now - (self.config.backfill or DEFAULT_BACKFILL)
        base = str(self.config.urls[0]) if self.config.urls else API
        url: str | None = first_url(since, base)
        limit = self.config.max_records or DEFAULT_MAX_RECORDS
        events: list[Event] = []
        notes: list[str] = []
        newest = since
        read = 0
        while url and read < limit:
            got = fetch(client, [url], headers=self.headers())
            try:
                page = json.loads(got.body)
            except ValueError as exc:
                raise SourceParseError(f"not JSON: {exc}") from exc
            if not isinstance(page, list):
                raise SourceParseError(f"expected a list of advisories, got {type(page).__name__}")
            for adv in page:
                read += 1
                if not isinstance(adv, dict):
                    continue
                if (updated := _ts(adv.get("updated_at"))) and updated > newest:
                    newest = updated
                if (event := to_event(adv, self.id)) is not None:
                    events.append(event)
            found = NEXT_RE.search(got.link or "")
            url = found[1] if found and page else None
        if url:
            notes.append(f"stopped at {limit} advisories; the rest follows next run")
        cursor = newest.isoformat()
        return FetchResult(
            events=events, state=SourceState(cursor=cursor), url=base, notes=notes, backlog=url is not None
        )
