"""Attacked now: the honeypot feed (ADR-046)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from waldo.attacks import attacked_cves, run_attacks
from waldo.score import threat_context
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 11, 12, tzinfo=UTC)
FEED = [
    {"cve": "CVE-2025-5777", "status": "exploited", "honeypot_attacks": 52643, "attacker_sources": 14,
     "last_seen": "2026-12-11T07:48:01Z", "url": "https://mirage.offseq.com/cve/CVE-2025-5777"},
    {"cve": "CVE-2017-9841", "honeypot_attacks": 3, "last_seen": "2026-12-11T00:00:00Z"},  # too few
    {"cve": "CVE-2020-1", "honeypot_attacks": 500, "last_seen": "2026-11-01T00:00:00Z"},  # too long ago
    {"cve": "not-a-cve"},
]  # fmt: skip


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "a.db")
    migrate(c)
    yield c
    c.close()


def test_feed_and_signal(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO threats (key, title, first_seen, last_changed, fingerprint)"
                 " VALUES ('CVE-2025-5777', 't', 'x', 'x', 'f')")  # fmt: skip
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES ('CVE-2025-5777', 'CVE-2025-5777')")
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=FEED))) as client:
        assert run_attacks(conn, client, NOW) == 1
        assert run_attacks(conn, client, NOW + timedelta(hours=2)) is None  # once a day
    assert attacked_cves(conn, NOW) == {"CVE-2025-5777"}
    ctx, _ = threat_context(conn, "CVE-2025-5777", NOW)
    assert ctx["attacked"] is True
    queued = conn.execute("SELECT value FROM meta WHERE key = 'rescore_keys'").fetchone()
    assert queued is not None and "CVE-2025-5777" in queued[0]  # scored again
    assert threat_context(conn, "CVE-2025-5777", NOW + timedelta(days=10))[0]["attacked"] is False
