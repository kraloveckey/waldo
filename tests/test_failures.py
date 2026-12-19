"""Failure injection: the world breaks, Waldo keeps going and says so.

* the network is down for everything (and only Kuma answers);
* every server answers 500 / 429, or garbage;
* a channel rejects every message;
* the database is locked by another writer for a moment.

A cycle must finish, count the failed sources, keep the state for the next cycle and report "down"
to Uptime Kuma instead of crashing the service.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import httpx
import pytest

from waldo.config.loader import load_config
from waldo.paths import resolve_paths
from waldo.runner import Runner

KUMA = "https://kuma.example/api/push/T"


def _run(config_dir: Path, tmp_path: Path, handler: httpx.MockTransport) -> tuple[int, list[str], Path]:
    result = load_config(config_dir, env={"UPTIME_KUMA_PUSH_URL": KUMA})
    assert result.bundle is not None
    paths = resolve_paths(config_dir, tmp_path / "data")
    with httpx.Client(transport=handler) as client:
        code = Runner(paths, result.bundle, client).run(once=True)
    return code, [], paths.db_file


def _kuma_and(fail: httpx.Response | Exception, seen: list[str]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "kuma.example":
            seen.append(str(request.url))
            return httpx.Response(200)
        if isinstance(fail, Exception):
            raise fail
        return fail

    return httpx.MockTransport(handler)


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ConnectError("network is down"),
        httpx.ReadTimeout("slow"),
        httpx.Response(500, text="oops"),
        httpx.Response(429, headers={"retry-after": "1"}),
        httpx.Response(200, content=b"\x00\xff garbage", headers={"content-type": "application/json"}),
        httpx.Response(403, json={"message": "API rate limit exceeded"}),
    ],
    ids=["offline", "timeout", "500", "429", "garbage", "403"],
)
def test_cycle_survives_a_broken_world(config_dir: Path, tmp_path: Path, failure: object) -> None:
    kuma: list[str] = []
    code, _, db = _run(config_dir, tmp_path, _kuma_and(failure, kuma))  # type: ignore[arg-type]
    assert code == 0  # the cycle finished; the service would go on
    with closing(sqlite3.connect(db)) as conn:
        actions = [r[0] for r in conn.execute("SELECT action FROM audit_log ORDER BY id")]
        crashed = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'collect' AND details LIKE '%crashed%'"
        ).fetchone()[0]
    assert actions[0] == "start" and "cycle" in actions and actions[-1] == "stop"
    assert crashed == 0, "a source crashed instead of failing cleanly"
    assert kuma, "Uptime Kuma heard nothing"


def test_channel_down_keeps_messages_for_later(config_dir: Path, tmp_path: Path) -> None:
    """Telegram / Discord / SMTP refuse everything: the outbox keeps the rows to retry."""
    from datetime import UTC, datetime

    from waldo.notify.outbox import OutboxReport, deliver
    from waldo.store import connect, migrate

    result = load_config(config_dir, env={"TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "-100"})
    assert result.bundle is not None
    conn = connect(tmp_path / "o.db")
    migrate(conn)
    conn.execute(
        "INSERT INTO threats (key, title, cvss, first_seen, last_changed, fingerprint)"
        " VALUES ('CVE-2026-1', 'x', 9.8, '2026-12-01', '2026-12-01', 'f')"
    )
    conn.execute(
        "INSERT INTO findings (id, threat_key, watch_id, domain, level, created_at, updated_at)"
        " VALUES (1, 'CVE-2026-1', 'keycloak', 'security', 4, '2026-12-01', '2026-12-01')"
    )
    conn.execute(
        "INSERT INTO notifications (finding_id, channel_ref, mode, idempotency_key, created_at)"
        " VALUES (1, 'tg-security:critical', 'instant', 'k1', '2026-12-01')"
    )
    conn.commit()
    down = httpx.MockTransport(lambda r: httpx.Response(502, text="bad gateway"))
    report = OutboxReport()
    with httpx.Client(transport=down) as client:
        deliver(conn, client, result.bundle, datetime(2026, 12, 2, tzinfo=UTC), report, sleep=lambda _s: None)
    row = conn.execute("SELECT status, attempts, last_error FROM notifications").fetchone()
    assert row[0] in ("pending", "failed") and row[1] >= 1
    assert "1:x" not in (row[2] or "")  # the token never lands in an error text
    conn.close()


def test_locked_database_waits_instead_of_failing(tmp_path: Path) -> None:
    """Another writer holds the lock for a moment (a CLI command during a cycle)."""
    import threading
    import time

    from waldo.store import connect, migrate

    db = tmp_path / "l.db"
    setup = connect(db)
    migrate(setup)
    setup.close()
    locked = threading.Event()

    def other_writer() -> None:
        first = connect(db)
        first.execute("BEGIN IMMEDIATE")
        first.execute("INSERT INTO meta (key, value) VALUES ('a', '1')")
        locked.set()
        time.sleep(0.5)
        first.commit()
        first.close()

    worker = threading.Thread(target=other_writer)
    worker.start()
    locked.wait(5)
    second = connect(db)
    start = time.monotonic()
    second.execute("BEGIN IMMEDIATE")  # busy_timeout: waits, no "database is locked"
    second.execute("INSERT INTO meta (key, value) VALUES ('b', '2')")
    second.commit()
    assert time.monotonic() - start >= 0.3
    worker.join()
    second.close()
