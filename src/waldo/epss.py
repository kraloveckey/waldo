"""EPSS in the database (ADR-028): the latest scores, applied to threats.

The collector stores the whole daily file in ``epss_scores``; every threat takes the highest score of
its CVE identifiers. A threat whose score moves by a whole percent gets a new fingerprint and is
queued for re-scoring (meta ``rescore_keys``), so EPSS rules can raise its level.
"""

from __future__ import annotations

import json
import sqlite3

from waldo.core.models import threat_fingerprint

RESCORE_KEYS = "rescore_keys"
EPSS_EPSILON = 0.0005  # smaller moves are not even stored


def epss_for(conn: sqlite3.Connection, key: str) -> tuple[float | None, float | None]:
    row = conn.execute(
        "SELECT MAX(s.epss), MAX(s.percentile) FROM threat_ids i JOIN epss_scores s ON s.cve = i.ident"
        " WHERE i.threat_key = ?",
        (key,),
    ).fetchone()
    return (row[0], row[1]) if row else (None, None)


def queue_rescore(conn: sqlite3.Connection, keys: list[str]) -> None:
    if not keys:
        return
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (RESCORE_KEYS,)).fetchone()
    queued = set(json.loads(row[0])) if row else set()
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (RESCORE_KEYS, json.dumps(sorted(queued | set(keys)))),
    )


def take_rescore(conn: sqlite3.Connection) -> set[str]:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (RESCORE_KEYS,)).fetchone()
    return set(json.loads(row[0])) if row else set()


def clear_rescore(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM meta WHERE key = ?", (RESCORE_KEYS,))


def store_scores(conn: sqlite3.Connection, scores: dict[str, tuple[float, float]], now: str) -> int:
    """Replace the score table and update threats; returns how many threats changed level-relevantly.

    Runs inside the collector's transaction.
    """
    conn.execute("DELETE FROM epss_scores")
    conn.executemany(
        "INSERT INTO epss_scores (cve, epss, percentile) VALUES (?, ?, ?)",
        ((cve, e, p) for cve, (e, p) in scores.items()),
    )
    best = {
        r[0]: (r[1], r[2])
        for r in conn.execute(
            "SELECT i.threat_key, MAX(s.epss), MAX(s.percentile) FROM threat_ids i"
            " JOIN epss_scores s ON s.cve = i.ident GROUP BY i.threat_key"
        )
    }
    rescore: list[str] = []
    rows = conn.execute(
        "SELECT key, epss, epss_percentile, kev, cvss, exploit_maturity, ransomware, fingerprint FROM threats"
    ).fetchall()
    for row in rows:
        epss, pct = best.get(row["key"], (None, None))
        old = row["epss"]
        if (old is None) == (epss is None) and (epss is None or abs(epss - old) < EPSS_EPSILON):
            continue
        fp = threat_fingerprint(row["kev"], epss, row["cvss"], row["exploit_maturity"], row["ransomware"])
        if fp != row["fingerprint"]:
            conn.execute(
                "UPDATE threats SET epss = ?, epss_percentile = ?, fingerprint = ?, last_changed = ?"
                " WHERE key = ?",
                (epss, pct, fp, now, row["key"]),
            )
            rescore.append(row["key"])
        else:
            conn.execute(
                "UPDATE threats SET epss = ?, epss_percentile = ? WHERE key = ?", (epss, pct, row["key"])
            )
    queue_rescore(conn, rescore)
    return len(rescore)
