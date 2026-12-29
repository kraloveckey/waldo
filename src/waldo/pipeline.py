"""Processing after collection: correlate → match → score (no network).

Origin of new findings:
- ``seed``    – the very first processing of a database, or ``waldo seed``: history, never notified;
              also threats changed only by a source's first successful run (a source added later
              brings its whole history at once – ADR-026);
- ``rematch`` – the watchlist changed and old threats now match differently: summarised, not alerted;
- ``live``    – everything else: candidates for instant notification.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime

from waldo.config.loader import ConfigBundle
from waldo.correlate import correlate
from waldo.epss import clear_rescore, take_rescore
from waldo.match import get_meta, invalidate_on_watchlist_change, match_pending, set_meta
from waldo.score import Origin, score

SEED_SOURCES = "seed_sources"  # sources whose first successful run is not processed yet (ADR-026)


def _seed_only(conn: sqlite3.Connection, pending: list[sqlite3.Row], seeding: set[str]) -> set[str]:
    """Threats that only events from first-run sources touched in this processing."""
    if not pending:
        return set()
    source_of = {row[0]: row[1] for row in pending}
    by_key: dict[str, set[str]] = {}
    ids = list(source_of)
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        marks = ",".join("?" * len(chunk))
        for event_id, key in conn.execute(
            f"SELECT event_id, threat_key FROM event_threats WHERE event_id IN ({marks})",  # noqa: S608
            chunk,
        ):
            by_key.setdefault(key, set()).add(source_of[event_id])
    return {key for key, sources in by_key.items() if sources <= seeding}


@dataclass
class ProcessResult:
    origin: Origin
    changed_threats: int = 0
    matched_threats: int = 0
    findings: dict[str, int] = field(default_factory=dict)
    seeded_threats: int = 0  # changed only by a source's first run: scored as seed
    seed_findings: dict[str, int] = field(default_factory=dict)  # their findings, never notified

    @property
    def summary(self) -> str:
        f = self.findings
        return (
            f"threats changed {self.changed_threats}, matched {self.matched_threats};"
            f" findings: new {f.get('new', 0)}, updated {f.get('updated', 0)},"
            f" escalated {f.get('escalated', 0)} ({self.origin})"
            + (
                f"; history (not notified): {self.seeded_threats} threats,"
                f" {self.seed_findings.get('new', 0)} new findings"
                if self.seeded_threats
                else ""
            )
        )


def process(
    conn: sqlite3.Connection,
    config: ConfigBundle,
    *,
    force_seed: bool = False,
    force_rematch: bool = False,
    now: datetime | None = None,
) -> ProcessResult:
    """Correlate, match and score. ``force_rematch``: match every threat again, as after a watchlist
    edit (origin ``rematch``: new findings are not sent as news)."""
    now = now or datetime.now(UTC)
    types = {s.id: s.type for s in config.sources.sources}
    first = get_meta(conn, "seeded_at") is None
    seeding = set(json.loads(get_meta(conn, SEED_SOURCES) or "[]"))
    pending = (
        conn.execute("SELECT id, source_id FROM events WHERE correlated_hash != content_hash").fetchall()
        if seeding
        else []
    )
    rematch = invalidate_on_watchlist_change(conn, config.watchlist)
    if force_rematch:
        conn.execute("UPDATE threats SET matched_at = NULL")
        rematch = True
    changed = correlate(conn, types, now)
    matched = match_pending(conn, config.watchlist, now)
    rescore = take_rescore(conn)  # enrichment (EPSS) moved these threats without new events
    origin: Origin = "seed" if (first or force_seed) else ("rematch" if rematch else "live")
    # threats whose fields changed but whose matches did not need recomputing still need re-scoring
    keys = sorted(set(matched) | changed | rescore)
    seed_keys = _seed_only(conn, pending, seeding) & set(keys) if origin == "live" else set()
    enrich_ids = {s.id for s in config.sources.sources if s.role == "enrich"}
    if origin == "live" and seeding & enrich_ids:
        # the first EPSS load scores every known CVE at once: history, not news (ADR-026, ADR-028)
        seed_keys |= rescore - set(matched) - changed
    counts = score(conn, [k for k in keys if k not in seed_keys], config.rules, config.watchlist, origin, now)
    seed_counts = (
        score(conn, sorted(seed_keys), config.rules, config.watchlist, "seed", now) if seed_keys else {}
    )
    if first or force_seed or seeding or rescore:
        conn.execute("BEGIN IMMEDIATE")
        if first or force_seed:
            set_meta(conn, "seeded_at", now.isoformat())
        if first or force_seed or seeding:
            set_meta(conn, SEED_SOURCES, "[]")
        clear_rescore(conn)
        conn.execute("COMMIT")
    return ProcessResult(origin, len(changed), len(matched), counts, len(seed_keys), seed_counts)
