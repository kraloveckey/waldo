"""Matcher: threats against the watchlist (ARCHITECTURE §5, ADR-020).

Layers, most reliable first; the first layer that hits wins and is stored as evidence:

1. ``cpe``     – vendor:product of a CPE in the record equals one in the watch item.
2. ``purl``    – package URL (type/namespace/name, version ignored) equals one in the watch item.
3. ``product`` – the advisory's own vendor/product text matches an alias.
4. ``alias``   – title or summary text matches an alias.

``exclude`` patterns cancel layers 3 and 4 for the text they match. Ecosystem packages without a
vendor (GHSA) only match through ``purl``: their names carry other products' names
("spring-data-mongodb", "mcp-gitlab").

Layers 3 and 4 on structured records (they name a vendor/product) only apply when the record's vendor
matches the item's ``match.vendors`` (ADR-021): "Ettercap ... NTLM" and "Kerberos Agent" are not Windows
advisories, "Microsoft Win32k ... Windows" is. Records of kind ``vuln`` are structured even without a
product (NVD before analysis); only news and advisory feeds use layer 4 without a vendor gate.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cached_property
from typing import Literal

from waldo.config.schema import WatchItem, Watchlist
from waldo.core.models import Event
from waldo.correlate import events_of
from waldo.logs import get_logger

log = get_logger(__name__)

How = Literal["cpe", "purl", "product", "alias"]
EVIDENCE_CONTEXT = 50


@dataclass(frozen=True)
class Hit:
    watch_id: str
    how: How
    evidence: str


def cpe_vendor_product(cpe: str) -> str | None:
    """``cpe:2.3:a:ibm:watsonxdata:2.4.0:*:...`` → ``ibm:watsonxdata``."""
    parts = cpe.split(":")
    if len(parts) >= 5 and parts[0] == "cpe":
        return f"{parts[3]}:{parts[4]}".lower()
    return None


def purl_base(purl: str) -> str:
    """Drop version, qualifiers and subpath: ``pkg:maven/org.keycloak/keycloak-services@26.0?x=y``
    → ``pkg:maven/org.keycloak/keycloak-services``."""
    base = purl.split("#", 1)[0].split("?", 1)[0]
    if "@" in base.split("/")[-1]:
        base = base.rsplit("@", 1)[0]
    type_, _, rest = base.partition("/")
    return f"{type_.lower()}/{rest}"


def norm_vendor(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def vendor_ok(record_vendors: set[str], item_vendors: set[str]) -> bool:
    """Gate for text-based layers (ADR-021). Prefix match: "Oracle Corporation" is "Oracle".

    Records without any vendor, and items without a ``vendors`` list, are not gated.
    """
    if not record_vendors or not item_vendors:
        return True
    return any(rv.startswith(iv) for rv in record_vendors for iv in item_vendors)


class CompiledItem:
    def __init__(self, item: WatchItem) -> None:
        self.item = item
        self.cpes = {c.lower() for c in item.match.cpe}
        self.purls = {purl_base(p) for p in item.match.purl}
        self.vendors = {norm_vendor(v) for v in item.match.vendors}

    @cached_property
    def aliases(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.item.match.aliases]

    @cached_property
    def excludes(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.item.match.exclude]

    def text_hit(self, text: str) -> re.Match[str] | None:
        if not text or any(x.search(text) for x in self.excludes):
            return None
        for pattern in self.aliases:
            found = pattern.search(text)
            if found:
                return found
        return None


def _snippet(text: str, found: re.Match[str]) -> str:
    start, end = max(0, found.start() - EVIDENCE_CONTEXT), found.end() + EVIDENCE_CONTEXT
    prefix, suffix = ("…" if start else ""), ("…" if end < len(text) else "")
    return prefix + " ".join(text[start:end].split()) + suffix


def match_events(events: Iterable[Event], items: Iterable[CompiledItem]) -> list[Hit]:
    # news adds references and the "actively exploited" signal, never a match (ADR-051)
    events = [e for e in events if e.kind != "news"]
    cpes = {vp for e in events for c in e.cpes for vp in [cpe_vendor_product(c)] if vp}
    cpes |= {vp for e in events for a in e.affected for c in a.cpes for vp in [cpe_vendor_product(c)] if vp}
    purls = {purl_base(p) for e in events for p in e.purls}
    # (vendor, "vendor product") per affected entry; the vendor gates that entry only
    products: dict[str, str | None] = {}
    structured_only = False
    for e in events:
        for a in e.affected:
            if not a.vendor and (a.package or a.purl):
                # an ecosystem package (GHSA): matched by purl only. Its name often carries another
                # product's name – spring-data-mongodb, mcp-gitlab – and it has no vendor to gate on.
                structured_only = True
                continue
            label = " ".join(x for x in (a.vendor, a.product or a.package) if x)
            if label:
                products.setdefault(label, a.vendor)
        if e.vendor or e.product:
            products.setdefault(" ".join(x for x in (e.vendor, e.product) if x), e.vendor)
    vendors = {norm_vendor(v) for v in products.values() if v}
    # a vulnerability-database record (cvelist, NVD, GHSA, KEV) is structured even when it names no
    # product yet: NVD before analysis has only a description, and "Spring Data MongoDB …" in a
    # description is not MongoDB. Only news and advisory feeds fall back to free-text matching.
    structured = bool(products) or structured_only or any(e.kind == "vuln" for e in events)
    # a structured record is matched by text on its own vulnerability records only: an advisory feed
    # item lists many CVEs and products ("… Apache HTTP Server, Apache Tomcat …"), so its text says
    # nothing about which of them this CVE is in (ADR-072)
    own = [e for e in events if e.kind == "vuln"] if structured else events
    texts = [("title", e.title) for e in own] + [("summary", e.summary or "") for e in own]

    hits: list[Hit] = []
    for ci in items:
        wid = ci.item.id
        cpe = sorted(cpes & ci.cpes)
        if cpe:
            hits.append(Hit(wid, "cpe", f"CPE {cpe[0]}"))
            continue
        purl = sorted(purls & ci.purls)
        if purl:
            hits.append(Hit(wid, "purl", f"package {purl[0]}"))
            continue
        hit: Hit | None = None
        for product, vendor in products.items():
            if not vendor_ok({norm_vendor(vendor)} if vendor else set(), ci.vendors):
                continue
            found = ci.text_hit(product)
            if found:
                hit = Hit(wid, "product", f"affected product '{product}' ~ /{found.re.pattern}/")
                break
        gated_ok = bool(vendors) and bool(ci.vendors) and vendor_ok(vendors, ci.vendors)
        text_allowed = not structured or gated_ok
        if hit is None and text_allowed:
            for field, text in texts:
                found = ci.text_hit(text)
                if found:
                    hit = Hit(wid, "alias", f"{field} ~ /{found.re.pattern}/: {_snippet(text, found)}")
                    break
        if hit:
            hits.append(hit)
    return hits


# Bump when the matching logic changes: every threat is matched again (origin "rematch"), so matches
# the new logic no longer makes are dropped and nothing old is announced as news.
# 2: vendorless ecosystem packages match by purl only (2026-12-02)
# 3: vulnerability records without a product (NVD before analysis) never match by free text (2026-12-02)
# 4: structured records ignore the text of advisory feed items that list many CVEs (2026-12-17)
MATCHER_VERSION = 4


def watchlist_hash(watchlist: Watchlist) -> str:
    payload = f"{MATCHER_VERSION}:{watchlist.model_dump_json()}"
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return str(row[0]) if row else None


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def invalidate_on_watchlist_change(conn: sqlite3.Connection, watchlist: Watchlist) -> bool:
    """If the watchlist changed since the last match pass, mark every threat for re-matching."""
    current = watchlist_hash(watchlist)
    previous = get_meta(conn, "watchlist_hash")
    if previous == current:
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        if previous is not None:
            count = conn.execute("UPDATE threats SET matched_at = NULL").rowcount
            log.info("watchlist changed, re-matching", threats=count)
        set_meta(conn, "watchlist_hash", current)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return previous is not None


def match_pending(conn: sqlite3.Connection, watchlist: Watchlist, now: datetime | None = None) -> list[str]:
    """Match every threat with ``matched_at IS NULL``. Returns the processed threat keys."""
    stamp = (now or datetime.now(UTC)).isoformat()
    items = [CompiledItem(i) for i in watchlist.items if i.active]
    keys = [r[0] for r in conn.execute("SELECT key FROM threats WHERE matched_at IS NULL ORDER BY key")]
    if not keys:
        return []
    total = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for key in keys:
            hits = match_events(events_of(conn, key), items)
            conn.execute("DELETE FROM matches WHERE threat_key = ?", (key,))
            for h in hits:
                conn.execute(
                    "INSERT INTO matches (threat_key, watch_id, how, evidence) VALUES (?, ?, ?, ?)",
                    (key, h.watch_id, h.how, h.evidence),
                )
            conn.execute("UPDATE threats SET matched_at = ? WHERE key = ?", (stamp, key))
            total += len(hits)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    log.info("matched", threats=len(keys), matches=total)
    return keys
