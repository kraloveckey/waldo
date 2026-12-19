"""Collector: runs due sources and stores their events.

Fetching runs in a small thread pool (network-bound); database writes happen afterwards in the
calling thread, one transaction per source (ADR-017). A failing source is recorded and never
stops the others.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import Source as SourceConfig
from waldo.core.models import Event
from waldo.epss import store_scores
from waldo.fleet import fleet_focus, osv_asks, store_fixes, store_fleet
from waldo.logs import get_logger
from waldo.sources import BaseSource, FetchResult, SourceParseError, SourceState, build_source
from waldo.sources.http import FetchError
from waldo.sources.osv import OsvSource
from waldo.sources.wazuh import WazuhSource
from waldo.store.blob import pack

log = get_logger(__name__)

DEFAULT_INTERVAL = {"A": timedelta(hours=1), "B": timedelta(hours=4)}
MAX_WORKERS = 4

Status = Literal["ok", "not_modified", "failed", "not_due", "inactive", "not_implemented"]


@dataclass
class SourceRun:
    source_id: str
    status: Status
    url: str | None = None
    new: int = 0
    updated: int = 0
    unchanged: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def total(self) -> int:
        return self.new + self.updated + self.unchanged


def interval_of(source: SourceConfig) -> timedelta:
    return source.interval or DEFAULT_INTERVAL[source.tier]


def _state_row(conn: sqlite3.Connection, source_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM sources_state WHERE source_id = ?", (source_id,)
    ).fetchone()
    return row


RETRY_AFTER_FAILURE = timedelta(minutes=15)


def is_due(source: SourceConfig, row: sqlite3.Row | None, now: datetime) -> bool:
    if row is None or not row["last_attempt_at"]:
        return True
    last = datetime.fromisoformat(row["last_attempt_at"])
    wait = interval_of(source)
    if row["last_error_at"] and row["last_error_at"] == row["last_attempt_at"]:
        wait = min(wait, RETRY_AFTER_FAILURE)  # a failed run is retried sooner (a tunnel that was down)
    return now - last >= wait


def _to_state(row: sqlite3.Row | None) -> SourceState:
    if row is None:
        return SourceState()
    return SourceState(
        cursor=row["cursor"], etag=row["etag"], last_modified=row["last_modified"], last_url=row["last_url"]
    )


SEED_SOURCES_KEY = "seed_sources"
BACKLOG_SOURCES = "backlog_sources"  # sources still reading their history page by page
# sources whose history arrived since the fleet last looked: the fleet's new signals are history too
FLEET_QUIET = "fleet.quiet_sources"


def _meta_set(conn: sqlite3.Connection, key: str) -> set[str]:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return set(json.loads(row[0])) if row else set()


def _meta_put(conn: sqlite3.Connection, key: str, value: set[str]) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(sorted(value))),
    )


def _classify(conn: sqlite3.Connection, events: Iterable[Event]) -> tuple[list[Event], list[Event], int]:
    """Split into (new, updated, unchanged_count) by comparing content hashes."""
    new: list[Event] = []
    updated: list[Event] = []
    unchanged = 0
    for event in events:
        row = conn.execute("SELECT content_hash FROM events WHERE id = ?", (event.id,)).fetchone()
        if row is None:
            new.append(event)
        elif row[0] != event.content_hash():
            updated.append(event)
        else:
            unchanged += 1
    return new, updated, unchanged


def _event_row(event: Event, now: str) -> dict[str, object]:
    return {
        "id": event.id,
        "source_id": event.source_id,
        "kind": event.kind,
        "title": event.title,
        "url": event.url,
        "published_at": event.published_at.isoformat() if event.published_at else None,
        "now": now,
        "ids": json.dumps(event.ids),
        "cpes": json.dumps(event.cpes),
        "purls": json.dumps(event.purls),
        "versions": json.dumps(event.versions),
        "summary": event.summary,
        "content_hash": event.content_hash(),
        "payload": pack(event.model_dump_json()),  # compressed (ADR-078)
    }


def _persist(
    conn: sqlite3.Connection,
    source: SourceConfig,
    result: FetchResult,
    run: SourceRun,
    now: datetime,
    config: ConfigBundle | None = None,
) -> None:
    stamp = now.isoformat()
    conn.execute("BEGIN IMMEDIATE")
    try:
        before = _state_row(conn, source.id)
        backlog = _meta_set(conn, BACKLOG_SOURCES)
        catching_up = before is None or before["last_ok_at"] is None or source.id in backlog
        if catching_up and (result.events or result.scores):
            # the first successful run brings the source's whole history: processed as seed (ADR-026);
            # a source that reads its history over several runs stays history until it has caught up
            _meta_put(conn, SEED_SOURCES_KEY, _meta_set(conn, SEED_SOURCES_KEY) | {source.id})
            _meta_put(conn, FLEET_QUIET, _meta_set(conn, FLEET_QUIET) | {source.id})
        if catching_up and result.backlog:
            _meta_put(conn, BACKLOG_SOURCES, backlog | {source.id})
        elif source.id in backlog:
            _meta_put(conn, BACKLOG_SOURCES, backlog - {source.id})
        # a feed may list one entry twice (same guid): the first one counts
        events = list({e.id: e for e in reversed(result.events)}.values())[::-1]
        new, updated, unchanged = _classify(conn, events)
        rescored = store_scores(conn, result.scores, stamp) if result.scores is not None else 0
        agents = store_fleet(conn, result.fleet, config) if result.fleet is not None else None
        if result.fixes is not None:
            store_fixes(conn, result.fixes, stamp)
        for event in new:
            conn.execute(
                "INSERT INTO events (id, source_id, kind, title, url, published_at, collected_at, ids, cpes,"
                " purls, versions, summary, content_hash, payload)"
                " VALUES (:id, :source_id, :kind, :title, :url, :published_at, :now, :ids, :cpes, :purls,"
                " :versions, :summary, :content_hash, :payload)",
                _event_row(event, stamp),
            )
        for event in updated:
            conn.execute(
                "UPDATE events SET title = :title, url = :url, published_at = :published_at, ids = :ids,"
                " cpes = :cpes, purls = :purls, versions = :versions, summary = :summary,"
                " content_hash = :content_hash, payload = :payload, updated_at = :now WHERE id = :id",
                _event_row(event, stamp),
            )
        conn.execute(
            "INSERT INTO sources_state (source_id, cursor, etag, last_modified, last_url, last_ok_at,"
            " last_attempt_at, items_last_run) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(source_id) DO UPDATE SET cursor = excluded.cursor, etag = excluded.etag,"
            " last_modified = excluded.last_modified, last_url = excluded.last_url,"
            " last_ok_at = excluded.last_ok_at, last_attempt_at = excluded.last_attempt_at,"
            # 304 Not Modified: keep the item count of the last real download
            " items_last_run = CASE WHEN ? THEN sources_state.items_last_run"
            " ELSE excluded.items_last_run END",
            (
                source.id, result.state.cursor, result.state.etag, result.state.last_modified,
                result.url, stamp, stamp, len(result.events), result.not_modified,
            ),
        )  # fmt: skip
        _audit(
            conn, source.id, run_status(result), new=len(new), updated=len(updated), unchanged=unchanged,
            rescored=rescored, fleet_agents=agents,
        )  # fmt: skip
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    run.new, run.updated, run.unchanged = len(new), len(updated) + rescored, unchanged


def run_status(result: FetchResult) -> Status:
    return "not_modified" if result.not_modified else "ok"


def _record_failure(conn: sqlite3.Connection, source: SourceConfig, error: str, now: datetime) -> None:
    stamp = now.isoformat()
    conn.execute(
        "INSERT INTO sources_state (source_id, last_error_at, last_error, last_attempt_at)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT(source_id) DO UPDATE SET last_error_at = excluded.last_error_at,"
        " last_error = excluded.last_error, last_attempt_at = excluded.last_attempt_at",
        (source.id, stamp, error[:2000], stamp),
    )
    _audit(conn, source.id, "failed", error=error[:500])


def _audit(conn: sqlite3.Connection, source_id: str, status: str, **details: object) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, object, details) VALUES (?, 'waldo', 'collect', ?, ?)",
        (datetime.now(UTC).isoformat(), source_id, json.dumps({"status": status, **details})),
    )


def _fetch_one(
    plugin: BaseSource, client: httpx.Client, state: SourceState
) -> tuple[FetchResult | None, str | None]:
    try:
        return plugin.fetch(client, state), None
    except FetchError as exc:
        return None, f"fetch failed: {exc}"
    except SourceParseError as exc:
        return None, f"parse failed: {exc}"
    except Exception as exc:  # a buggy plugin must not stop the other sources
        log.exception("source crashed", source=plugin.id)
        return None, f"crashed: {type(exc).__name__}: {exc}"


def collect(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    *,
    only: set[str] | None = None,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
) -> list[SourceRun]:
    """Run every due source (or ``only`` these ids). ``force`` ignores intervals.

    ``dry_run`` fetches and parses, reports what would change, and writes nothing.
    """
    now = now or datetime.now(UTC)
    runs: list[SourceRun] = []
    todo: list[tuple[SourceConfig, BaseSource, SourceState, SourceRun]] = []

    for source in config.sources.sources:
        if only is not None and source.id not in only:
            continue
        if not source.active:
            runs.append(SourceRun(source.id, "inactive"))
            continue
        plugin = build_source(source)
        if plugin is None:
            runs.append(SourceRun(source.id, "not_implemented"))
            continue
        if isinstance(plugin, WazuhSource):
            # read only the detections of CVEs Waldo has a signal for (ADR-034)
            plugin.focus = fleet_focus(conn, config.rules.fleet)
        if isinstance(plugin, OsvSource):
            # fixed versions for fleet detections Wazuh gave none for (ADR-070)
            plugin.asks = osv_asks(conn, now)
        row = _state_row(conn, source.id)
        if not force and not is_due(source, row, now):
            runs.append(SourceRun(source.id, "not_due"))
            continue
        run = SourceRun(source.id, "ok")
        runs.append(run)
        todo.append((source, plugin, _to_state(row), run))

    if not todo:
        return runs

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(todo)), thread_name_prefix="fetch") as pool:
        futures = [pool.submit(_fetch_one, plugin, client, state) for _, plugin, state, _ in todo]
        results = [f.result() for f in futures]

    for (source, _, _, run), (result, error) in zip(todo, results, strict=True):
        run.seconds = round(time.monotonic() - started, 2)
        if result is None:
            run.status, run.error = "failed", error
            log.warning("source failed", source=source.id, error=error)
            if not dry_run:
                _record_failure(conn, source, error or "unknown error", now)
            continue
        run.status, run.url, run.notes = run_status(result), result.url, result.notes
        if dry_run:
            new, updated, unchanged = _classify(conn, result.events)
            run.new, run.updated, run.unchanged = len(new), len(updated), unchanged
        else:
            _persist(conn, source, result, run, now, config)
        log.info("source collected", source=source.id, status=run.status, new=run.new, updated=run.updated)
    return runs


def reset_source(
    conn: sqlite3.Connection, source_id: str, source_types: Mapping[str, str], now: datetime
) -> tuple[int, int]:
    """Forget what a source brought (ADR-068): its events and links go, each threat they touched is
    rebuilt from its other events (or dropped when none is left), and the source's next run reads its
    history again, silently, as a first run does. Returns (events, threats)."""
    from waldo.correlate import _rebuild

    keys = [r[0] for r in conn.execute(
        "SELECT DISTINCT t.threat_key FROM event_threats t JOIN events e ON e.id = t.event_id"
        " WHERE e.source_id = ?", (source_id,)
    )]  # fmt: skip
    stamp = now.isoformat()
    conn.execute("BEGIN IMMEDIATE")
    try:
        n = conn.execute("DELETE FROM events WHERE source_id = ?", (source_id,)).rowcount
        conn.execute("DELETE FROM refs WHERE source_id = ?", (source_id,))
        conn.execute("DELETE FROM sources_state WHERE source_id = ?", (source_id,))
        for key in keys:
            if conn.execute("SELECT 1 FROM event_threats WHERE threat_key = ?", (key,)).fetchone():
                _rebuild(conn, key, source_types, stamp)
            else:
                conn.execute("DELETE FROM threats WHERE key = ?", (key,))
        _meta_put(conn, BACKLOG_SOURCES, _meta_set(conn, BACKLOG_SOURCES) - {source_id})
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return n, len(keys)
