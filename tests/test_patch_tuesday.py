"""Patch Tuesday: Microsoft's monthly release in one message (ADR-075)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path

import httpx
import pytest

from conftest import replace_in
from test_actions import finding, threat
from test_notify import ENV
from waldo.config.loader import ConfigBundle, load_config
from waldo.core.models import Level
from waldo.patch_tuesday import SENT_KEY, due, release, run_patch_tuesday, second_tuesday, text
from waldo.store import connect, migrate

TUESDAY = date(2026, 12, 8)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "p.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "# patch_tuesday:\n#   channels: [tg-security:security-releases, "
               "discord-security-releases]\n#   hour: 9", "patch_tuesday:\n  channels: [tg-security:digest]\n"
               "  hour: 9")  # fmt: skip
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def msrc_event(conn: sqlite3.Connection, key: str, day: str) -> None:
    event_id = f"msrc-{key}-{day}"
    conn.execute(
        "INSERT INTO events (id, source_id, kind, title, published_at, collected_at)"
        " VALUES (?, 'msrc', 'advisory', ?, ?, ?)",
        (event_id, key, f"{day}T17:00:00+00:00", f"{day}T18:00:00+00:00"),
    )
    conn.execute("INSERT INTO event_threats (event_id, threat_key) VALUES (?, ?)", (event_id, key))


def test_second_tuesday() -> None:
    assert second_tuesday(2026, 12) == TUESDAY
    assert second_tuesday(2027, 2) == date(2027, 2, 9)
    assert second_tuesday(2026, 9) == date(2026, 9, 8)  # the 1st is a Tuesday: the 8th


def test_due_from_wednesday_until_saturday(bundle: ConfigBundle) -> None:
    tz = bundle.rules.schedule.timezone
    assert tz
    assert due(bundle, datetime(2026, 12, 9, 6, 0, tzinfo=UTC)) in (None, TUESDAY)
    assert due(bundle, datetime(2026, 12, 9, 12, 0, tzinfo=UTC)) == TUESDAY
    assert due(bundle, datetime(2026, 12, 11, 12, 0, tzinfo=UTC)) == TUESDAY
    assert due(bundle, datetime(2026, 12, 13, 12, 0, tzinfo=UTC)) is None
    assert due(bundle, datetime(2026, 12, 8, 12, 0, tzinfo=UTC)) is None


def test_summary_and_send(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    watch = bundle.watchlist.items[0]
    for key, kev in (("CVE-2026-1000", True), ("CVE-2026-1001", False), ("CVE-2026-1002", False)):
        threat(conn, key, kev=kev)
        msrc_event(conn, key, TUESDAY.isoformat())
    msrc_event(conn, "CVE-2026-1000", "2026-11-10")  # another month: not counted twice
    finding(conn, "CVE-2026-1000", watch.id, Level.CRITICAL, 0)
    finding(conn, "CVE-2026-1001", watch.id, Level.MEDIUM, 0)
    rel = release(conn, bundle, TUESDAY)
    assert (rel.total, rel.concern, rel.exploited) == (3, 2, ["CVE-2026-1000"])
    body = text(rel)
    assert body.startswith(
        "🗓 <b>Patch Tuesday | December 2026</b>\nMicrosoft released 3 CVEs on Tue 8 Dec; 2 concern"
    )
    assert f"🔴 <b>{watch.name}</b>: 2 CVEs" in body and "releaseNote/2026-Dec" in body
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    wednesday = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert run_patch_tuesday(conn, client, bundle, wednesday, sleep=lambda _: None) is True
        assert run_patch_tuesday(conn, client, bundle, wednesday, sleep=lambda _: None) is False  # once
    assert (
        len(sent) == 1
        and conn.execute("SELECT value FROM meta WHERE key = ?", (SENT_KEY,)).fetchone()[0] == "2026-12"
    )


def test_nothing_before_the_feed_catches_up(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as client:
        assert run_patch_tuesday(conn, client, bundle, datetime(2026, 12, 9, 12, 0, tzinfo=UTC)) is False
    assert "None of them" not in text(release(conn, bundle, TUESDAY))
