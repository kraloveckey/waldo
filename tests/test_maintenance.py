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
