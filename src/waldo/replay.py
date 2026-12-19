"""Replay a recorded day (ADR-066): what Waldo would have found and sent, without sending anything.

* ``export``: the events your sources brought in a time window, as gzip JSON lines. Feed content
  only: no findings, no fleet (Wazuh), no leaks; release events (they name your stack) only on request.
* ``run``: the events go through a fresh in-memory store with a config (yours, or the example one):
  correlate, match, score, plan, and every message is rendered for its channel. Nothing is sent and
  the real database is not touched.

The store keeps only the latest content of an event, so a record that was updated in the window
(an old CVE NVD touched again) cannot be replayed as an update. Such events are exported as
``known``: the replay stores them first as history (silent, like a first run), then the new events as
one live cycle. What it shows is what the day brought that was new; changes to known records are not
reproduced. Files without the flag (older exports) treat events published more than three days before
the day as known.

Uses: a regression test with a real day (tests/test_replay.py), and "what would this rules.yaml change
have sent yesterday?" before changing it for real.
"""

from __future__ import annotations

import gzip
import json
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
from waldo.core.models import Event, Level
from waldo.store.blob import unpack

PRIVATE_TYPES = {"wazuh"}  # facts about your environment, never exported
LEGACY_KNOWN = timedelta(days=3)


def export_events(
    conn: sqlite3.Connection,
    config: ConfigBundle,
    since: datetime,
    until: datetime,
    *,
    releases: bool = False,
) -> list[str]:
    """One JSON line per event collected or changed in [since, until), oldest first:
    ``{"known": <collected before the window>, "event": {...}}``."""
    private = {s.id for s in config.sources.sources if s.type in PRIVATE_TYPES}
    start, end = since.isoformat(), until.isoformat()
    rows = conn.execute(
        "SELECT source_id, kind, payload, collected_at < ? AS known FROM events"
        " WHERE (collected_at >= ? AND collected_at < ?) OR (updated_at >= ? AND updated_at < ?)"
        " ORDER BY COALESCE(updated_at, collected_at), id",
        (start, start, end, start, end),
    ).fetchall()
    return [
        '{"known": ' + ("true" if r["known"] else "false") + ', "event": ' + unpack(r["payload"]) + "}"
        for r in rows
        if r["source_id"] not in private and (releases or r["kind"] != "release")
    ]


def write(path: Path, lines: list[str]) -> int:
    with gzip.open(path, "wb", compresslevel=9) as f:
        f.write(("\n".join(lines) + "\n").encode())
    return path.stat().st_size


@dataclass
class Recorded:
    event: Event
    known: bool | None  # None: an older export without the flag


def load(path: Path) -> list[Recorded]:
    out = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            data = json.loads(line)
            if "event" in data and "known" in data:
                out.append(Recorded(Event.model_validate(data["event"]), bool(data["known"])))
            else:
                out.append(Recorded(Event.model_validate(data), None))
    return out


@dataclass
class Rendered:
    channel_ref: str
    mode: str  # instant | digest
    threat_key: str
    payload: dict[str, Any]


@dataclass
class ReplayResult:
    events: int = 0
    known: int = 0  # stored as history before the live cycle
    threats: int = 0
    findings: Counter[str] = field(default_factory=Counter)  # level name → count (live findings)
    messages: list[Rendered] = field(default_factory=list)
    digests: dict[str, list[str]] = field(default_factory=dict)  # channel ref → parts
    snapshot: list[tuple[str, str, str]] = field(default_factory=list)  # (threat, watch item, level)

    def per_channel(self) -> Counter[str]:
        return Counter(f"{m.channel_ref} ({m.mode})" for m in self.messages)


def _store(conn: sqlite3.Connection, events: list[Event], stamp: str) -> None:
    conn.execute("BEGIN")
    for e in events:
        conn.execute(
            "INSERT OR REPLACE INTO events (id, source_id, kind, title, url, published_at, collected_at, ids,"
            " cpes, purls, versions, summary, content_hash, payload)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                e.id, e.source_id, e.kind, e.title, e.url,
                e.published_at.isoformat() if e.published_at else None, stamp, json.dumps(e.ids),
                json.dumps(e.cpes), json.dumps(e.purls), json.dumps(e.versions), e.summary,
                e.content_hash(), e.model_dump_json(),
            ),
        )  # fmt: skip
    conn.execute("COMMIT")


def run(recorded: list[Recorded] | list[Event], config: ConfigBundle, now: datetime) -> ReplayResult:
    """Known events as history, then the new ones as one live cycle; every message rendered, none sent."""
    from waldo.notify.digest import Digest, Entry, discord_parts, email_text, telegram_parts
    from waldo.notify.message import build_message
    from waldo.notify.outbox import OutboxReport, plan, render
    from waldo.pipeline import process
    from waldo.store import connect, migrate

    items = [r if isinstance(r, Recorded) else Recorded(r, None) for r in recorded]
    cutoff = now - LEGACY_KNOWN

    def known(r: Recorded) -> bool:
        if r.known is not None:
            return r.known
        return r.event.published_at is not None and r.event.published_at < cutoff

    unique = list({r.event.id: r for r in items}.values())
    history = [r.event for r in unique if known(r)]
    fresh = [r.event for r in unique if not known(r)]

    conn = connect(Path(":memory:"))
    try:
        migrate(conn)
        before = now - timedelta(days=1)
        if history:  # the first process of a store is history: silent (ADR-026)
            _store(conn, history, before.isoformat())
            process(conn, config, now=before)
        else:
            conn.execute("INSERT INTO meta (key, value) VALUES ('seeded_at', ?)", (before.isoformat(),))
        _store(conn, fresh, now.isoformat())
        process(conn, config, now=now)

        result = ReplayResult(events=len(unique), known=len(history))
        result.threats = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        for row in conn.execute(
            "SELECT threat_key, watch_id, level FROM findings WHERE domain = 'security' AND level > 0"
            " AND origin = 'live' ORDER BY threat_key, watch_id"
        ):
            name = Level(row["level"]).name
            result.findings[name] += 1
            result.snapshot.append((row["threat_key"], row["watch_id"], name))

        planned = plan(conn, config, now, OutboxReport(), require_configured=False)
        messages = {}
        digest_entries: dict[str, list[Entry]] = {}
        for n, p in enumerate(planned):
            channel = config.channels.get(p.channel_ref.partition(":")[0])
            if not isinstance(channel, TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel):
                continue
            if p.finding_id not in messages:
                messages[p.finding_id] = build_message(conn, p.finding_id, config)
            message = messages[p.finding_id]
            if p.mode == "digest":
                digest_entries.setdefault(p.channel_ref, []).append(Entry([n], message))
                continue
            result.messages.append(Rendered(p.channel_ref, p.mode, p.threat_key, render(message, channel)))
        today = now.date()
        for ref, entries in digest_entries.items():
            channel = config.channels.get(ref.partition(":")[0])
            rules = config.rules.digest
            digest = Digest(ref, entries, list_updated_from=rules.list_updated_from,
                            links_per_group=rules.links_per_group, max_parts=rules.max_parts)  # fmt: skip
            if isinstance(channel, DiscordChannel):
                parts = discord_parts(digest, today)
            elif isinstance(channel, EmailChannel):
                parts = [email_text(digest, today)]
            else:
                parts = telegram_parts(digest, today)
            result.digests[ref] = parts
        return result
    finally:
        conn.close()
