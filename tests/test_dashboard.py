"""The management page (ADR-048)."""

from __future__ import annotations

import re
import sqlite3
import stat
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from test_notify import ENV
from waldo.config.loader import ConfigBundle, load_config
from waldo.core.models import Level
from waldo.dashboard import build, run_dashboard, write_dashboard
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 11, 10, tzinfo=UTC)  # a Friday


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "d.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def finding(conn: sqlite3.Connection, key: str, level: Level, created: datetime, *,
            acked: datetime | None = None, kev: bool = False) -> None:  # fmt: skip
    conn.execute("INSERT OR IGNORE INTO threats (key, title, first_seen, last_changed, fingerprint, kev)"
                 " VALUES (?, ?, 'x', 'x', 'f', ?)", (key, f"<script>{key}</script>", int(kev)))  # fmt: skip
    conn.execute(
        "INSERT INTO findings (threat_key, watch_id, domain, level, state, created_at, updated_at, origin,"
        " acked_at)"
        " VALUES (?, 'keycloak', 'security', ?, ?, ?, ?, 'live', ?)",
        (key, int(level), "acked" if acked else "notified", created.isoformat(), created.isoformat(),
         acked.isoformat() if acked else None),
    )  # fmt: skip


def test_weeks_tiles_and_history(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    finding(conn, "CVE-2026-1", Level.HIGH, NOW - timedelta(days=1))
    finding(conn, "CVE-2026-2", Level.CRITICAL, NOW - timedelta(days=60))  # long overdue
    finding(conn, "CVE-2026-3", Level.LOW, NOW - timedelta(days=2))  # below high: not counted as found
    finding(conn, "CVE-2026-4", Level.HIGH, NOW - timedelta(days=9), acked=NOW - timedelta(days=8))
    board = build(conn, bundle, NOW)
    assert len(board.weeks) == 12 and board.weeks[-1][0].isoformat() == "2026-12-07"
    assert board.weeks[-1][1:] == (1, 0) and board.weeks[-2][1:] == (1, 1)
    overdue = next(t for t in board.tiles if t.key == "overdue")
    assert overdue.value == 1 and overdue.delta is None  # no week-ago value yet
    assert [o["key"] for o in board.overdue] == ["CVE-2026-2"]
    assert not any(t.key.startswith("fleet") for t in board.tiles)  # fleet is off in the example
    # a week later the tile shows the change against the stored value
    finding(conn, "CVE-2026-5", Level.CRITICAL, NOW - timedelta(days=50))
    later = build(conn, bundle, NOW + timedelta(days=7))
    tile = next(t for t in later.tiles if t.key == "overdue")
    assert (tile.value, tile.delta) == (3, 2)  # CVE-2026-1 is past its high SLA by then too
    assert [d.isoformat() for d, _ in later.overdue_trend] == ["2026-12-11", "2026-12-18"]


def test_page_is_self_contained_and_private(
    conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path
) -> None:
    finding(conn, "CVE-2026-2", Level.CRITICAL, NOW - timedelta(days=60))
    path = write_dashboard(conn, bundle, tmp_path, NOW)
    page = path.read_text()
    assert path.name == "dashboard.html" and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "<script>CVE" not in page  # titles and keys are escaped
    sources = re.findall(r'(?:src|href)="(https?://[^"]+)"', page)
    assert all(
        u.startswith(("https://nvd.nist.gov/", "https://osv.dev/")) for u in sources
    )  # links only, no loads
    assert "Overdue patches" in page and "The line builds up day by day" in page
    # once a day by itself
    assert run_dashboard(conn, bundle, tmp_path, NOW + timedelta(hours=2)) is None
    assert run_dashboard(conn, bundle, tmp_path, NOW + timedelta(hours=25)) == path
