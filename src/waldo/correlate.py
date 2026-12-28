"""Correlator: many events from many sources → one threat per real-world vulnerability (ARCHITECTURE §4.3).

Rules:
- An event that names exactly one CVE links all its other identifiers (GHSA, vendor IDs) to that CVE.
- An event that names several CVEs (a vendor bulletin) is attached to each CVE; its other identifiers
  are not linked, because they cannot be attributed to one CVE.
- Without a CVE, the first other identifier (GHSA, vendor ID) is the key; without any, a URL hash.
- When identifiers reveal that two threats are the same, they are merged into the canonical key
  (CVE beats GHSA beats vendor ID beats URL hash).
- Threat fields are rebuilt from all linked events with a fixed source precedence.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime
from typing import Any

from waldo.core.models import EXPLOIT_ORDER, CvssScore, Event, ExploitMaturity, Reference, Threat
from waldo.core.urls import normalize_url
from waldo.epss import epss_for
from waldo.logs import get_logger
from waldo.store.blob import unpack

log = get_logger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CORRELATED_KINDS = ("vuln", "advisory", "intel", "news")  # news: references and signals only (ADR-051)

# Lower rank wins. Structured CVE data first, catalogs last.
TYPE_RANK = {"cvelist": 0, "nvd": 1, "ghsa": 2, "osv": 3, "csaf": 4, "rss": 5, "html": 6, "kev": 7}
CVSS_SOURCE_RANK = {"cna": 0, "adp:CISA-ADP": 1, "ghsa": 2, "nvd": 3}
CVSS_VERSION_RANK = {"3.1": 0, "3.0": 1, "4.0": 2, "2.0": 3}


def key_rank(key: str) -> int:
    if CVE_RE.match(key):
        return 0
    if key.startswith("GHSA-"):
        return 1
    if key.startswith("URL-"):
        return 3
    return 2


def url_key(url: str | None, fallback: str) -> str:
    basis = normalize_url(url) if url else fallback
    return "URL-" + hashlib.sha256(basis.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- linking


def targets_for(event: Event) -> list[tuple[str, list[str]]]:
    """(canonical key, identifiers to link) for every threat this event concerns."""
    cves = [i for i in dict.fromkeys(event.ids) if CVE_RE.match(i)]
    others = [i for i in dict.fromkeys(event.ids) if not CVE_RE.match(i)]
    if len(cves) == 1:
        return [(cves[0], [cves[0], *others])]
    if cves:
        return [(cve, [cve]) for cve in cves]
    if others:
        return [(others[0], others)]
    key = url_key(event.url, f"{event.source_id}:{event.guid}")
    return [(key, [key])]


def _existing_keys(conn: sqlite3.Connection, idents: list[str]) -> list[str]:
    marks = ",".join("?" * len(idents))
    rows = conn.execute(f"SELECT DISTINCT threat_key FROM threat_ids WHERE ident IN ({marks})", idents)  # noqa: S608
    return [r[0] for r in rows]


def _ensure_threat(conn: sqlite3.Connection, key: str, now: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO threats (key, title, first_seen, last_changed, fingerprint)"
        " VALUES (?, ?, ?, ?, '')",
        (key, key, now, now),
    )


def _merge_into(conn: sqlite3.Connection, keep: str, gone: str) -> None:
    """Move everything from threat ``gone`` to ``keep`` and delete ``gone``."""
    conn.execute("UPDATE OR IGNORE threat_ids SET threat_key = ? WHERE threat_key = ?", (keep, gone))
    conn.execute("UPDATE OR IGNORE event_threats SET threat_key = ? WHERE threat_key = ?", (keep, gone))
    conn.execute("UPDATE OR IGNORE refs SET threat_key = ? WHERE threat_key = ?", (keep, gone))
    # matches and findings are recomputed for ``keep``; the merged threat's ones are dropped
    conn.execute("DELETE FROM threats WHERE key = ?", (gone,))
    conn.execute("UPDATE threats SET matched_at = NULL WHERE key = ?", (keep,))
    log.info("threats merged", keep=keep, gone=gone)


def _link(conn: sqlite3.Connection, event_id: str, canonical: str, idents: list[str], now: str) -> str:
    """Attach the event to the right threat, merging threats when identifiers overlap."""
    found = _existing_keys(conn, idents)
    candidates = sorted({canonical, *found}, key=lambda k: (key_rank(k), k))
    keep = candidates[0]
    exists = conn.execute("SELECT 1 FROM threats WHERE key = ?", (keep,)).fetchone()
    if not exists:
        others = [k for k in found if k != keep]
        if others:
            # rename the best existing threat to the better key (cascades to all tables)
            conn.execute("UPDATE threats SET key = ? WHERE key = ?", (keep, others[0]))
            found = [keep if k == others[0] else k for k in found]
        else:
            _ensure_threat(conn, keep, now)
    for other in {k for k in found if k != keep}:
        _merge_into(conn, keep, other)
    for ident in dict.fromkeys([keep, *idents]):
        conn.execute("INSERT OR IGNORE INTO threat_ids (ident, threat_key) VALUES (?, ?)", (ident, keep))
    conn.execute("INSERT OR IGNORE INTO event_threats (event_id, threat_key) VALUES (?, ?)", (event_id, keep))
    return keep


# ---------------------------------------------------------------- field precedence


def _rank(event: Event, types: Mapping[str, str]) -> int:
    return TYPE_RANK.get(types.get(event.source_id, ""), 9)


def best_cvss(scores: Iterable[CvssScore]) -> CvssScore | None:
    ranked = sorted(
        scores,
        key=lambda c: (CVSS_SOURCE_RANK.get(c.source, 2), CVSS_VERSION_RANK.get(c.version, 9)),
    )
    return ranked[0] if ranked else None


def exploit_maturity(events: Iterable[Event]) -> ExploitMaturity:
    level: ExploitMaturity = "none"

    def bump(value: ExploitMaturity) -> None:
        nonlocal level
        if EXPLOIT_ORDER[value] > EXPLOIT_ORDER[level]:
            level = value

    for event in events:
        if event.kev is not None:
            bump("exploited")
        exploitation = event.ssvc.get("Exploitation", "").lower()
        if exploitation == "active":
            bump("exploited")
        elif exploitation == "poc":
            bump("poc")
        if any(r.type in ("exploit", "poc") for r in event.references):
            bump("poc")
        # a Metasploit module, a verified Exploit-DB entry or a Nuclei template (ADR-058)
        if any(r.type in ("exploit", "scanner") and r.verified for r in event.references):
            bump("weaponized")
    return level


def own_ids(event: Event, key: str) -> set[str]:
    """The identifiers an event gives threat ``key``. A bulletin for many CVEs (an Ubuntu USN, a vendor
    advisory) names this CVE, not its siblings: they are other threats, not aliases (ADR-080)."""
    cves = {i for i in event.ids if CVE_RE.match(i)}
    if len(cves) > 1:
        return {key} if key in cves else set()
    return set(event.ids)


def build_threat(key: str, events: list[Event], types: Mapping[str, str]) -> Threat:
    ordered = sorted(events, key=lambda e: (_rank(e, types), e.source_id))
    title = next((e.title for e in ordered if e.title and e.title != key), key)
    summary = next((e.summary for e in ordered if e.summary), None)
    published = [e.published_at for e in events if e.published_at]
    cvss = best_cvss(c for e in events for c in e.cvss)
    kev = [e.kev for e in events if e.kev is not None]
    # any source that saw it exploited wins over an earlier "none" (CIRCL sightings, ADR-068)
    stated = [e.ssvc["Exploitation"] for e in ordered if "Exploitation" in e.ssvc]
    ssvc = "active" if any(s.lower() == "active" for s in stated) else next(iter(stated), None)

    refs: list[Reference] = []
    seen: set[str] = set()
    for event in ordered:
        for ref in event.references:
            norm = normalize_url(ref.url)
            if norm not in seen:
                seen.add(norm)
                refs.append(ref.model_copy(update={"url": norm}))

    return Threat(
        key=key,
        aliases=sorted({i for e in events for i in own_ids(e, key)} | {key}),
        title=title,
        summary=summary,
        published_at=min(published) if published else None,
        ssvc_exploitation=ssvc,
        cvss=cvss.score if cvss else None,
        cvss_source=f"{cvss.source} v{cvss.version}" if cvss else None,
        kev=bool(kev),
        kev_added_at=_midnight(min(k.date_added for k in kev)) if kev else None,
        ransomware=any(k.ransomware for k in kev),
        exploit_maturity=exploit_maturity(events),
        references=refs,
    )


def _midnight(day: date) -> datetime:
    return datetime.combine(day, datetime.min.time(), tzinfo=UTC)


def events_of(conn: sqlite3.Connection, key: str) -> list[Event]:
    rows = conn.execute(
        "SELECT e.payload FROM events e JOIN event_threats t ON t.event_id = e.id WHERE t.threat_key = ?",
        (key,),
    )
    return [Event.model_validate_json(unpack(r[0])) for r in rows]


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _rebuild(conn: sqlite3.Connection, key: str, types: Mapping[str, str], now: str) -> bool:
    """Recompute the threat row from its events. Returns True if anything decision-relevant changed."""
    events = events_of(conn, key)
    if not events:
        return False
    epss, pct = epss_for(conn, key)
    threat = build_threat(key, events, types).model_copy(update={"epss": epss, "epss_percentile": pct})
    row = conn.execute("SELECT * FROM threats WHERE key = ?", (key,)).fetchone()
    values: dict[str, Any] = {
        "aliases": json.dumps(threat.aliases),
        "title": threat.title,
        "summary": threat.summary,
        "published_at": _iso(threat.published_at),
        "ssvc_exploitation": threat.ssvc_exploitation,
        "cvss": threat.cvss,
        "cvss_source": threat.cvss_source,
        "epss": threat.epss,
        "epss_percentile": threat.epss_percentile,
        "kev": int(threat.kev),
        "kev_added_at": _iso(threat.kev_added_at),
        "ransomware": int(threat.ransomware),
        "exploit_maturity": threat.exploit_maturity,
        "fingerprint": threat.fingerprint(),
    }
    changed = row is None or any(row[k] != v for k, v in values.items())
    if changed:
        sets = ", ".join(f"{k} = :{k}" for k in values)
        conn.execute(
            f"UPDATE threats SET {sets}, last_changed = :now, matched_at = NULL WHERE key = :key",  # noqa: S608
            {**values, "now": now, "key": key},
        )
    for ref in threat.references:
        conn.execute(
            "INSERT OR IGNORE INTO refs"
            " (threat_key, url, type, source_id, title, stars, verified, first_seen)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (key, ref.url, ref.type, ref.source_id, ref.title, ref.stars, int(ref.verified), now),
        )
    return changed


def correlate(
    conn: sqlite3.Connection, source_types: Mapping[str, str], now: datetime | None = None
) -> set[str]:
    """Correlate every new or changed event. Returns the keys of threats whose fields changed."""
    stamp = (now or datetime.now(UTC)).isoformat()
    marks = ",".join("?" * len(CORRELATED_KINDS))
    pending = conn.execute(
        f"SELECT id, payload, content_hash FROM events WHERE correlated_hash != content_hash"  # noqa: S608
        f" AND kind IN ({marks}) ORDER BY collected_at, id",
        CORRELATED_KINDS,
    ).fetchall()
    if not pending:
        return set()
    touched: set[str] = set()
    conn.execute("BEGIN IMMEDIATE")
    try:
        for row in pending:
            event = Event.model_validate_json(unpack(row["payload"]))
            for canonical, idents in targets_for(event):
                touched.add(_link(conn, row["id"], canonical, idents, stamp))
            conn.execute(
                "UPDATE events SET correlated_hash = ? WHERE id = ?", (row["content_hash"], row["id"])
            )
        # a merge may have removed some touched keys
        live = {k for k in touched if conn.execute("SELECT 1 FROM threats WHERE key = ?", (k,)).fetchone()}
        changed = {k for k in sorted(live) if _rebuild(conn, k, source_types, stamp)}
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    log.info("correlated", events=len(pending), threats=len(live), changed=len(changed))
    return changed


# after ADR-080 a threat names one CVE, two or three when single-CVE records sharing a GHSA or vendor
# ID merged them; more is a sibling list from a many-CVE bulletin written before the fix
CVE_LIMIT = 3
REPAIR_BATCH = 200
_TOO_MANY_CVES = "(SELECT count(*) FROM json_each(threats.aliases) WHERE value LIKE 'CVE-%') > ?"


def oversized(conn: sqlite3.Connection) -> int:
    """Threats whose aliases still carry the siblings of a many-CVE bulletin (ADR-080)."""
    row = conn.execute(f"SELECT count(*) FROM threats WHERE {_TOO_MANY_CVES}", (CVE_LIMIT,))  # noqa: S608
    return int(row.fetchone()[0])


def repair_aliases(
    conn: sqlite3.Connection, source_types: Mapping[str, str], now: datetime | None = None
) -> int:
    """Rebuild the threats whose aliases name more than ``CVE_LIMIT`` CVEs, ``REPAIR_BATCH`` per
    transaction. Returns how many."""
    stamp = (now or datetime.now(UTC)).isoformat()
    keys = [
        r[0]
        for r in conn.execute(f"SELECT key FROM threats WHERE {_TOO_MANY_CVES}", (CVE_LIMIT,))  # noqa: S608
    ]
    for start in range(0, len(keys), REPAIR_BATCH):
        conn.execute("BEGIN IMMEDIATE")
        try:
            for key in keys[start : start + REPAIR_BATCH]:
                _rebuild(conn, key, source_types, stamp)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    return len(keys)
