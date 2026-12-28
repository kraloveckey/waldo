"""Keep the database small (ADR-078).

Three things grow without bound: raw event payloads (the full JSON of every record a source
brought), the audit log (a row per cycle and per collected source) and free pages left behind
by updates. Payloads are now stored compressed (``store.blob``); this module

* reports what takes the space (``stats``),
* trims the audit log once a day to ``rules.storage.audit_days`` (``prune``),
* rewrites payloads still stored as text and returns free pages to the disk (``compact``).

``compact`` is never automatic: VACUUM rewrites the whole file and holds the database for a
while, so it runs only from ``waldo db compact``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from waldo.correlate import oversized, repair_aliases
from waldo.store.blob import pack

PRUNE_KEY = "storage.pruned"
BATCH = 500
# doctor: suggest ``waldo db compact`` past these
FREE_SHARE = 0.25
FREE_MIN_BYTES = 50 * 2**20


@dataclass
class Stats:
    file_bytes: int
    page_size: int
    pages: int
    free_pages: int
    events: int
    text_payloads: int  # not compressed yet
    oversized: int = 0  # threats with aliases from before ADR-080
    tables: list[tuple[str, int]] = field(default_factory=list)  # (name, bytes), largest first

    @property
    def free_bytes(self) -> int:
        return self.free_pages * self.page_size

    @property
    def worth_compacting(self) -> bool:
        free = self.free_bytes >= FREE_MIN_BYTES and self.free_pages >= self.pages * FREE_SHARE
        return free or self.text_payloads > 0 or self.oversized > 0


def file_bytes(db: Path) -> int:
    """The database with its WAL and shared-memory files."""
    return sum(p.stat().st_size for p in db.parent.glob(db.name + "*") if p.is_file())


def _tables(conn: sqlite3.Connection) -> list[tuple[str, int]]:
    """Bytes per table, indexes included, when SQLite has the dbstat table; else empty."""
    try:
        rows = conn.execute(
            "SELECT COALESCE(m.tbl_name, s.name) AS t, SUM(s.pgsize) AS b FROM dbstat s"
            " LEFT JOIN sqlite_master m ON m.name = s.name GROUP BY t ORDER BY b DESC"
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [(str(r[0]), int(r[1])) for r in rows]


def stats(conn: sqlite3.Connection, db: Path) -> Stats:
    return Stats(
        file_bytes=file_bytes(db) if db.exists() else 0,
        page_size=int(conn.execute("PRAGMA page_size").fetchone()[0]),
        pages=int(conn.execute("PRAGMA page_count").fetchone()[0]),
        free_pages=int(conn.execute("PRAGMA freelist_count").fetchone()[0]),
        events=int(conn.execute("SELECT count(*) FROM events").fetchone()[0]),
        text_payloads=int(
            conn.execute("SELECT count(*) FROM events WHERE typeof(payload) = 'text'").fetchone()[0]
        ),
        tables=_tables(conn),
        oversized=oversized(conn),
    )


def prune(conn: sqlite3.Connection, audit_days: int, now: datetime, force: bool = False) -> int | None:
    """Delete audit rows older than ``audit_days``, at most once a day. None when not due."""
    if audit_days <= 0:
        return None
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (PRUNE_KEY,)).fetchone()
    if not force and row and now - datetime.fromisoformat(row[0]) < timedelta(days=1):
        return None
    cutoff = (now - timedelta(days=audit_days)).isoformat()
    conn.execute("BEGIN")
    try:
        # keep the newest cycle rows whatever their age: doctor reads them
        n = conn.execute(
            "DELETE FROM audit_log WHERE ts < ? AND id NOT IN ("
            " SELECT max(id) FROM audit_log WHERE action IN ('cycle', 'cycle_failed') GROUP BY action)",
            (cutoff,),
        ).rowcount
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (PRUNE_KEY, now.isoformat()),
        )
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return n


@dataclass
class CompactReport:
    before: int
    after: int
    packed: int
    repaired: int = 0


def pack_payloads(conn: sqlite3.Connection, batch: int = BATCH) -> int:
    """Compress payloads still stored as text, ``batch`` rows per transaction."""
    done = 0
    while True:
        rows = conn.execute(
            "SELECT id, payload FROM events WHERE typeof(payload) = 'text' LIMIT ?", (batch,)
        ).fetchall()
        if not rows:
            return done
        conn.execute("BEGIN")
        try:
            conn.executemany("UPDATE events SET payload = ? WHERE id = ?", [(pack(r[1]), r[0]) for r in rows])
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        done += len(rows)


def compact(
    conn: sqlite3.Connection, db: Path, batch: int = BATCH, source_types: Mapping[str, str] | None = None
) -> CompactReport:
    """Compress text payloads, rebuild threats with oversized aliases (ADR-080), then VACUUM."""
    before = file_bytes(db)
    packed = pack_payloads(conn, batch)
    repaired = repair_aliases(conn, source_types or {})
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return CompactReport(before=before, after=file_bytes(db), packed=packed, repaired=repaired)
