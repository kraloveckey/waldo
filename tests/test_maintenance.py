import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from waldo.doctor import check_database
from waldo.store import connect, migrate
from waldo.store.blob import pack, unpack
from waldo.store.maintenance import PRUNE_KEY, compact, prune, stats

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / "waldo.db"


@pytest.fixture
def conn(db: Path) -> Iterator[sqlite3.Connection]:
    c = connect(db)
    migrate(c)
    yield c
    c.close()


def add_event(conn: sqlite3.Connection, n: int, payload: str | bytes) -> None:
    conn.execute(
        "INSERT INTO events (id, source_id, kind, title, collected_at, content_hash, payload)"
        " VALUES (?, 's', 'vuln', 't', ?, 'h', ?)",
        (f"e{n}", NOW.isoformat(), payload),
    )


def audit(conn: sqlite3.Connection, action: str, ts: datetime) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, 'waldo', ?, '{}')",
        (ts.isoformat(), action),
    )


def test_pack_roundtrip_and_text_passthrough() -> None:
    text = json.dumps({"a": "ü" * 500})
    packed = pack(text)
    assert isinstance(packed, bytes) and len(packed) < len(text)
    assert unpack(packed) == text and unpack(text) == text


def test_compact_packs_legacy_text_payloads(conn: sqlite3.Connection, db: Path) -> None:
    body = json.dumps({"summary": "x" * 4000})
    for n in range(7):
        add_event(conn, n, body)
    add_event(conn, 99, pack(body))
    assert stats(conn, db).text_payloads == 7
    assert check_database(conn, db)[0].status == "warn"
    report = compact(conn, db, batch=3)
    assert report.packed == 7
    rows = conn.execute("SELECT typeof(payload), payload FROM events").fetchall()
    assert {r[0] for r in rows} == {"blob"} and all(unpack(r[1]) == body for r in rows)
    assert stats(conn, db).text_payloads == 0 and check_database(conn, db) == []


def test_prune_keeps_recent_rows_and_last_cycle(conn: sqlite3.Connection) -> None:
    old = NOW - timedelta(days=400)
    audit(conn, "collect", old)
    audit(conn, "cycle", old - timedelta(days=1))
    audit(conn, "cycle", old)  # the newest cycle row, kept although old
    audit(conn, "collect", NOW - timedelta(days=10))
    assert prune(conn, 180, NOW) == 2
    left = conn.execute("SELECT action, ts FROM audit_log ORDER BY id").fetchall()
    assert [(r[0], r[1]) for r in left] == [
        ("cycle", old.isoformat()),
        ("collect", (NOW - timedelta(days=10)).isoformat()),
    ]
    assert conn.execute("SELECT value FROM meta WHERE key = ?", (PRUNE_KEY,)).fetchone()[0] == NOW.isoformat()
    assert prune(conn, 180, NOW + timedelta(hours=3)) is None  # once a day
    assert prune(conn, 0, NOW + timedelta(days=3)) is None  # 0 keeps everything


def test_a_many_cve_bulletin_gives_no_sibling_aliases(conn: sqlite3.Connection, db: Path) -> None:
    """An Ubuntu USN lists many CVEs: each one is its own threat with its own aliases (ADR-080)."""
    from waldo.core.models import Event
    from waldo.correlate import CVE_LIMIT, correlate, own_ids, repair_aliases

    cves = [f"CVE-2026-{100000 + n}" for n in range(CVE_LIMIT + 5)]
    usn = Event(source_id="ubuntu-usn", guid="u1", kind="advisory", ids=[*cves, "USN-9999-1"], title="PHP")
    record = Event(source_id="cvelist", guid="c1", kind="vuln", ids=[cves[0], "GHSA-aaaa-bbbb-cccc"],
                   title="Mysqlnd over-read")  # fmt: skip
    assert own_ids(usn, cves[0]) == {cves[0]} and own_ids(usn, "CVE-1999-0001") == set()
    for n, event in enumerate([usn, record]):
        conn.execute(
            "INSERT INTO events (id, source_id, kind, title, collected_at, content_hash, payload)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (f"e{n}", event.source_id, event.kind, event.title, NOW.isoformat(), f"h{n}",
             pack(event.model_dump_json())),
        )  # fmt: skip
    types = {"ubuntu-usn": "rss", "cvelist": "cvelist"}
    correlate(conn, types, NOW)
    aliases = json.loads(conn.execute("SELECT aliases FROM threats WHERE key = ?", (cves[0],)).fetchone()[0])
    assert aliases == [cves[0], "GHSA-aaaa-bbbb-cccc"]
    assert conn.execute("SELECT count(*) FROM threats").fetchone()[0] == len(cves)
    # a row written before the fix is repaired by compact
    conn.execute("UPDATE threats SET aliases = ? WHERE key = ?", (json.dumps(cves[: CVE_LIMIT + 1]), cves[1]))
    conn.execute("UPDATE threats SET aliases = ? WHERE key = ?", (json.dumps(cves[:CVE_LIMIT]), cves[2]))
    assert stats(conn, db).oversized == 1
    assert repair_aliases(conn, types, NOW) == 1
    assert json.loads(
        conn.execute("SELECT aliases FROM threats WHERE key = ?", (cves[1],)).fetchone()[0]
    ) == [cves[1]]
    assert stats(conn, db).oversized == 0
