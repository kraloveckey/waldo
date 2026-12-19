import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from waldo.collect import collect
from waldo.config.loader import ConfigBundle, load_config
from waldo.store import connect, migrate
from waldo.store.blob import unpack

FIXTURE = Path(__file__).parent / "fixtures" / "kev" / "catalog.json"
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env={})
    assert result.bundle is not None
    return result.bundle


class Feed:
    """Mock KEV endpoint whose content can change between runs."""

    def __init__(self) -> None:
        self.doc = json.loads(FIXTURE.read_text())
        self.status = 200
        self.requests = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if request.url.path.endswith("deltaLog.json"):  # cvelist: nothing changed
            return httpx.Response(200, content=b"[]")
        if self.status != 200:
            return httpx.Response(self.status)
        body = json.dumps(self.doc).encode()
        etag = f'"{hash(body)}"'
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        return httpx.Response(200, content=body, headers={"etag": etag})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


def counts(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])


def test_first_run_stores_everything(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    runs = {r.source_id: r for r in collect(conn, feed.client(), bundle, now=NOW)}
    kev = runs["cisa-kev"]
    assert kev.status == "ok" and kev.new == len(feed.doc["vulnerabilities"])
    assert runs["osv"].status == "ok"  # nothing on the fleet: nothing to ask
    assert counts(conn) == kev.new
    raw = conn.execute("SELECT payload FROM events LIMIT 1").fetchone()[0]
    assert isinstance(raw, bytes)  # compressed (ADR-078)
    stored = json.loads(unpack(raw))
    assert stored["kev"]["date_added"]


def test_not_due_then_forced_304(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    collect(conn, feed.client(), bundle, now=NOW)
    again = {r.source_id: r for r in collect(conn, feed.client(), bundle, now=NOW + timedelta(minutes=5))}
    assert again["cisa-kev"].status == "not_due"
    forced = {r.source_id: r for r in collect(conn, feed.client(), bundle, force=True, now=NOW)}
    assert forced["cisa-kev"].status == "not_modified"
    items = conn.execute("SELECT items_last_run FROM sources_state WHERE source_id='cisa-kev'").fetchone()[0]
    assert items == len(feed.doc["vulnerabilities"]), "304 must keep the last item count"


def test_changed_entry_is_updated(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    collect(conn, feed.client(), bundle, now=NOW)
    feed.doc["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Known"
    feed.doc["vulnerabilities"].append(dict(feed.doc["vulnerabilities"][1], cveID="CVE-2026-999999"))
    run = next(
        r for r in collect(conn, feed.client(), bundle, force=True, now=NOW) if r.source_id == "cisa-kev"
    )
    assert (run.new, run.updated) == (1, 1)
    assert run.unchanged == len(feed.doc["vulnerabilities"]) - 2


def test_failure_is_recorded_and_retried_later(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    feed.status = 500
    run = next(r for r in collect(conn, feed.client(), bundle, now=NOW) if r.source_id == "cisa-kev")
    assert run.status == "failed" and run.error and "HTTP 500" in run.error
    row = conn.execute(
        "SELECT last_error, last_ok_at FROM sources_state WHERE source_id='cisa-kev'"
    ).fetchone()
    assert "HTTP 500" in row[0] and row[1] is None
    feed.status = 200
    later = NOW + timedelta(minutes=31)
    run = next(r for r in collect(conn, feed.client(), bundle, now=later) if r.source_id == "cisa-kev")
    assert run.status == "ok" and run.new > 0


def test_dry_run_writes_nothing(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    run = next(
        r for r in collect(conn, feed.client(), bundle, dry_run=True, now=NOW) if r.source_id == "cisa-kev"
    )
    assert run.new > 0
    assert counts(conn) == 0
    assert conn.execute("SELECT COUNT(*) FROM sources_state").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0


def test_only_filter(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    feed = Feed()
    runs = collect(conn, feed.client(), bundle, only={"osv"}, now=NOW)
    assert [r.source_id for r in runs] == ["osv"]
    assert feed.requests == 0


def test_failed_source_is_retried_sooner() -> None:
    from datetime import UTC, datetime, timedelta

    from waldo.collect import is_due
    from waldo.config.schema import Source

    source = Source.model_validate({"id": "s", "type": "kev", "tier": "A", "kind": "vuln",
                                    "urls": ["https://x.example/k.json"], "interval": "1h"})  # fmt: skip
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    attempt = (now - timedelta(minutes=20)).isoformat()
    ok = {"last_attempt_at": attempt, "last_error_at": None}
    failed = {"last_attempt_at": attempt, "last_error_at": attempt}
    assert not is_due(source, ok, now)  # type: ignore[arg-type]
    assert is_due(source, failed, now)  # type: ignore[arg-type]
    assert not is_due(source, failed, now - timedelta(minutes=10))  # type: ignore[arg-type]
