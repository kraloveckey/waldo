"""Attacked now (ADR-046): CVEs that honeypots see exploited these days.

KEV says a CVE has been exploited at some point; EPSS says it probably will be. Neither says
"someone is throwing this at the internet right now". OffSeq's Mirage honeypot fleet publishes
every CVE it observes exploited, with the number of attacks, attacker sources and the last time
seen – a free daily feed (CC BY 4.0, attribution: OffSeq Cybersecurity), no key.

Once a day the feed replaces ``attack_signals``. A CVE counts as **attacked** in the rules when
it was seen within ``ATTACK_DAYS`` days with at least ``MIN_ATTACKS`` attacks. CVEs that become
attacked (or stop being) are scored again; on the Wazuh fleet "attacked" is one more alert signal.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta

import httpx

from waldo.config.loader import ConfigBundle
from waldo.logs import get_logger

log = get_logger(__name__)

FEED = "https://mirage.offseq.com/feed/cves.json"
LAST_KEY = "attacks.last"
EVERY = timedelta(hours=24)
ATTACK_DAYS = 7
MIN_ATTACKS = 10


def attacked_since(now: datetime) -> str:
    return (now - timedelta(days=ATTACK_DAYS)).isoformat()


def attacked_cves(conn: sqlite3.Connection, now: datetime) -> set[str]:
    rows = conn.execute("SELECT cve FROM attack_signals WHERE last_seen >= ? AND attacks >= ?",
                        (attacked_since(now), MIN_ATTACKS))  # fmt: skip
    return {r[0] for r in rows}


def run_attacks(
    conn: sqlite3.Connection,
    client: httpx.Client,
    now: datetime,
    config: ConfigBundle | None = None,
    *,
    force: bool = False,
) -> int | None:
    """Refresh the feed when due; returns how many CVEs are attacked now (None: not run)."""
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last and now - datetime.fromisoformat(last[0]) < EVERY:
        return None
    try:
        r = client.get(FEED, timeout=60.0)
        r.raise_for_status()
        rows = r.json()
        if not isinstance(rows, list):
            raise ValueError("not a list")
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("attack feed failed", error=f"{type(exc).__name__}: {str(exc)[:120]}")
        return None
    before = attacked_cves(conn, now)
    conn.execute("DELETE FROM attack_signals")
    conn.executemany(
        "INSERT OR REPLACE INTO attack_signals (cve, attacks, sources, last_seen, status, url, fetched_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(str(x["cve"]), int(x.get("honeypot_attacks") or 0), int(x.get("attacker_sources") or 0),
          str(x.get("last_seen") or ""), x.get("status"), x.get("url"), now.isoformat())
         for x in rows if isinstance(x, dict) and str(x.get("cve", "")).startswith("CVE-")],
    )  # fmt: skip
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY, now.isoformat()),
    )
    after = attacked_cves(conn, now)
    if changed := before ^ after:
        marks = ",".join("?" * len(changed))
        keys = [r[0] for r in conn.execute(
            f"SELECT DISTINCT threat_key FROM threat_ids WHERE ident IN ({marks})", sorted(changed))]  # noqa: S608  # fmt: skip
        if last is None and config is not None:
            # the first load raises old findings at once: history, scored without sending (ADR-026)
            from waldo.score import score

            score(conn, keys, config.rules, config.watchlist, "seed", now)
        else:
            from waldo.epss import queue_rescore

            queue_rescore(conn, keys)
    log.info("attack feed loaded", cves=len(rows), attacked=len(after), changed=len(changed))
    return len(after)
