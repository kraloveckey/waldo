"""Patch Tuesday: one summary of Microsoft's monthly release for your products (ADR-075).

Microsoft publishes its security updates on the second Tuesday of the month. The CVEs arrive one by
one from the MSRC feed and are scored like any other; this adds the overview a team plans the
month's patching from: how many CVEs Microsoft released, how many concern your watch items, which
are exploited, and per product the CVEs with the highest score.

Sent once a month, on the Wednesday after (``rules.patch_tuesday.hour``, schedule timezone), when the
feed has caught up; a missed Wednesday is made up until Saturday. ``waldo patch-tuesday`` shows it.
"""

from __future__ import annotations

import calendar
import html
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx

from waldo.config.loader import ConfigBundle
from waldo.logs import get_logger
from waldo.notify.channels import SendError

log = get_logger(__name__)

SENT_KEY = "patch_tuesday.sent"
LINKS = 8
LEVEL_DOT = {5: "🔴", 4: "🟠", 3: "🟡", 2: "🔵", 1: "⚪", 0: "⚪"}


def second_tuesday(year: int, month: int) -> date:
    first = date(year, month, 1)
    return first + timedelta(days=(calendar.TUESDAY - first.weekday()) % 7 + 7)


@dataclass
class Product:
    name: str
    level: int = 0
    cves: list[tuple[str, float | None, bool]] = field(default_factory=list)  # (cve, cvss, exploited)


@dataclass
class Release:
    day: date
    total: int
    products: list[Product]

    @property
    def exploited(self) -> list[str]:
        return sorted({c for p in self.products for c, _, hot in p.cves if hot})

    @property
    def concern(self) -> int:
        return len({c for p in self.products for c, _, _ in p.cves})


def msrc_sources(config: ConfigBundle) -> list[str]:
    return [s.id for s in config.sources.sources if any("msrc.microsoft.com" in str(u) for u in s.urls)]


def release(conn: sqlite3.Connection, config: ConfigBundle, day: date) -> Release:
    """What Microsoft released on ``day`` (and the next day, for time zones), from the MSRC feed."""
    ids = msrc_sources(config)
    window = (day.isoformat(), (day + timedelta(days=1)).isoformat())
    if not ids:
        return Release(day, 0, [])
    marks = ",".join("?" * len(ids))
    joins = (
        " FROM events e JOIN event_threats et ON et.event_id = e.id JOIN threats t ON t.key = et.threat_key"
    )
    where = f" WHERE e.source_id IN ({marks}) AND substr(e.published_at, 1, 10) BETWEEN ? AND ?"
    total = conn.execute(f"SELECT COUNT(DISTINCT t.key){joins}{where}", (*ids, *window)).fetchone()[0]
    names = {w.id: w.name for w in config.watchlist.items}
    products: dict[str, Product] = {}
    for row in conn.execute(
        "SELECT DISTINCT f.watch_id, t.key, t.cvss, f.level, t.kev, t.exploit_maturity, t.ssvc_exploitation"
        f"{joins} JOIN findings f ON f.threat_key = t.key AND f.domain = 'security'{where}",
        (*ids, *window),
    ):
        p = products.setdefault(row[0], Product(names.get(row[0], row[0])))
        hot = bool(row[4]) or row[5] == "exploited" or (row[6] or "").lower() == "active"
        p.cves.append((row[1], row[2], hot))
        p.level = max(p.level, row[3])
    for p in products.values():
        p.cves.sort(key=lambda c: (not c[2], -(c[1] or 0), c[0]))
    ordered = sorted(products.values(), key=lambda p: (-p.level, -len(p.cves), p.name))
    return Release(day, total, ordered)


def text(rel: Release) -> str:
    month = rel.day.strftime("%B %Y")
    note = rel.day.strftime("%Y-%b")
    lines = [
        f"🗓 <b>Patch Tuesday | {month}</b>",
        f"Microsoft released {rel.total} CVEs on {rel.day:%a %-d %b}; {rel.concern} concern your products.",
    ]
    if rel.exploited:
        links = ", ".join(f'<a href="https://msrc.microsoft.com/update-guide/vulnerability/{c}">{c}</a>'
                          for c in rel.exploited)  # fmt: skip
        lines += ["", f"🔥 <b>Exploited:</b> {links}"]
    if rel.products:
        lines.append("")
        for p in rel.products:
            top = max((c[1] for c in p.cves if c[1] is not None), default=None)
            score = f", max CVSS {top:.1f}" if top is not None else ""
            shown = ", ".join(f'<a href="https://msrc.microsoft.com/update-guide/vulnerability/{c}">{c}</a>'
                              for c, _, _ in p.cves[:LINKS])  # fmt: skip
            more = f" +{len(p.cves) - LINKS} more" if len(p.cves) > LINKS else ""
            n = len(p.cves)
            dot = LEVEL_DOT.get(p.level, "⚪")
            lines.append(
                f"{dot} <b>{html.escape(p.name)}</b>: {n} CVE{'s' * (n != 1)}{score} – {shown}{more}"
            )
    elif rel.total:
        lines += ["", "None of them match your watchlist."]
    lines += [
        "",
        f'📄 <a href="https://msrc.microsoft.com/update-guide/releaseNote/{note}">Release notes</a>',
    ]
    return "\n".join(lines)


def due(config: ConfigBundle, now: datetime) -> date | None:
    """The Patch Tuesday to report now, if any: from its Wednesday at ``hour`` until Saturday."""
    rules = config.rules.patch_tuesday
    if rules is None:
        return None
    local = now.astimezone(ZoneInfo(config.rules.schedule.timezone))
    tuesday = second_tuesday(local.year, local.month)
    start = datetime.combine(tuesday + timedelta(days=1), datetime.min.time(), local.tzinfo).replace(
        hour=rules.hour
    )
    return tuesday if start <= local < start + timedelta(days=3) else None


def run_patch_tuesday(conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle, now: datetime, *,
                      sleep: Callable[[float], None] = time.sleep) -> bool:  # fmt: skip
    from waldo.reports import _send

    day = due(config, now)
    rules = config.rules.patch_tuesday
    if day is None or rules is None:
        return False
    stamp = day.strftime("%Y-%m")
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (SENT_KEY,)).fetchone()
    if row and row[0] == stamp:
        return False
    rel = release(conn, config, day)
    if rel.total == 0:  # the feed has not caught up yet: try again next cycle
        return False
    try:
        for ref in rules.channels:
            _send(client, config, ref, text(rel))
            sleep(1.0)
    except SendError as exc:
        log.warning("patch tuesday summary failed", error=str(exc))
        return False
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (SENT_KEY, stamp),
    )
    log.info("patch tuesday summary sent", month=stamp, cves=rel.total, concern=rel.concern)
    return True
