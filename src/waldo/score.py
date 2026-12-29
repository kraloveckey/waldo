"""Scoring: matches → findings with a level and human-readable reasons (ARCHITECTURE §6).

The rules live in ``rules.yaml`` and are compiled by the config loader. For every match of a threat
the security rules run top to bottom: the first rule that holds sets the level, and every rule
that holds at that level or above adds its reason. Modifiers then cap the level. Threats that
match nothing are scored too (``matched = false``): the rules decide whether they become INFO
context or are dropped.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from waldo.attacks import MIN_ATTACKS, attacked_since
from waldo.config.schema import Modifier, Rule, RulesFile, WatchItem, Watchlist
from waldo.core.models import Event, Level
from waldo.correlate import events_of
from waldo.logs import get_logger
from waldo.versions import item_verdict

log = get_logger(__name__)

NO_WATCH = ""  # watch_id of findings for threats that match nothing
CLOSED_BY = "waldo: no longer matches"  # acked_by of a sent finding whose match disappeared
Origin = Literal["live", "rematch", "seed"]

# Text signals (borrowed from SecPulse): a source says the flaw is exploited, or it is a bundled library.
EXPLOITED_RE = re.compile(
    r"actively exploited|exploited in the wild|under active exploitation"
    r"|\bzero-day\b|\b0-day\b|known exploited",
    re.IGNORECASE,
)
DEPENDENCY_RE = re.compile(
    r"\bdependency in\b|third[- ]party (?:library|component|dependency)", re.IGNORECASE
)


@dataclass
class Verdict:
    level: Level
    reasons: list[str] = field(default_factory=list)


def evaluate(rules: Iterable[Rule], modifiers: Iterable[Modifier], ctx: Mapping[str, Any]) -> Verdict:
    level: Level | None = None
    reasons: list[str] = []
    for rule in rules:
        assert rule.compiled is not None, "rules must be compiled by the config loader"
        if rule.compiled.evaluate(ctx):
            if level is None:
                level = rule.level
            # reasons of lower-level rules would contradict the verdict ("not our stack" on a match)
            if rule.reason and rule.level >= level:
                reasons.append(rule.reason)
    verdict = Verdict(level if level is not None else Level.DROP, reasons)
    if verdict.level is Level.DROP:
        return verdict
    for mod in modifiers:
        assert mod.compiled is not None
        if mod.compiled.evaluate(ctx) and verdict.level > mod.cap:
            verdict.level = mod.cap
            if mod.reason:
                verdict.reasons.append(f"capped at {mod.cap.name}: {mod.reason}")
    return verdict


def current_keys(conn: sqlite3.Connection, keys: Iterable[str]) -> list[str]:
    """Keys as they are now: a key queued earlier may have been merged into another threat by the
    correlator (a GHSA id that gained its CVE) – follow it through threat_ids, drop it if gone."""
    out: dict[str, None] = {}
    for key in keys:
        if conn.execute("SELECT 1 FROM threats WHERE key = ?", (key,)).fetchone():
            out[key] = None
            continue
        row = conn.execute("SELECT threat_key FROM threat_ids WHERE ident = ?", (key,)).fetchone()
        if row and conn.execute("SELECT 1 FROM threats WHERE key = ?", (row[0],)).fetchone():
            out[row[0]] = None
    return list(out)


def threat_context(conn: sqlite3.Connection, key: str, now: datetime) -> tuple[dict[str, Any], str]:
    """Context fields that do not depend on the watch item, and the text used for text signals."""
    row = conn.execute("SELECT * FROM threats WHERE key = ?", (key,)).fetchone()
    events = events_of(conn, key)
    text = " ".join([row["title"] or "", row["summary"] or "", *(e.title for e in events)])
    kinds = {e.kind for e in events}
    published = datetime.fromisoformat(row["published_at"]) if row["published_at"] else None
    ctx = {
        "age_days": (now - published).days if published else None,
        "kev": bool(row["kev"]),
        # days since CISA added it: an old KEV entry newly matched is not breaking news
        "kev_age_days": (now - datetime.fromisoformat(row["kev_added_at"])).days
        if row["kev_added_at"]
        else None,
        "exploited_text": row["ssvc_exploitation"] == "active" or bool(EXPLOITED_RE.search(text)),
        "exploit_maturity": row["exploit_maturity"],
        "epss": row["epss"],
        "cvss": row["cvss"],
        # honeypots see it attacked these days (ADR-046)
        "attacked": conn.execute(
            "SELECT 1 FROM attack_signals a JOIN threat_ids i ON i.ident = a.cve"
            " WHERE i.threat_key = ? AND a.last_seen >= ? AND a.attacks >= ?",
            (key, attacked_since(now), MIN_ATTACKS),
        ).fetchone()
        is not None,
        "kind": "vuln"
        if "vuln" in kinds
        else ("advisory" if "advisory" in kinds else next(iter(kinds), "vuln")),
    }
    return ctx, text


def item_context(
    item: WatchItem | None, watchlist: Watchlist, text: str, verdict: str, how: str | None
) -> dict[str, Any]:
    if item is None:
        return {"matched": False, "hot": False, "dependency": False, "bundled": False,
                "version_verdict": "unknown", "criticality": None, "exposure": None}  # fmt: skip
    rules = item.rules
    # matched only through the product list, and the product is not named in the text:
    # the flaw is in a component shipped inside the product (netty in "Red Hat build of Keycloak")
    named = any(re.search(a, text, re.IGNORECASE) for a in item.match.aliases)
    return {
        "matched": True,
        "bundled": how == "product" and not named,
        "hot": bool(rules and rules.hot_re and re.search(rules.hot_re, text, re.IGNORECASE)),
        "dependency": bool(rules and rules.dependency_low and DEPENDENCY_RE.search(text)),
        "version_verdict": verdict,
        "criticality": item.criticality or watchlist.defaults.criticality,
        "exposure": item.exposure or watchlist.defaults.exposure,
    }


def _upsert(
    conn: sqlite3.Connection, key: str, watch_id: str, verdict: Verdict, origin: Origin, now: str
) -> Literal["new", "updated", "escalated", "dropped", "same"]:
    row = conn.execute(
        "SELECT id, level, reasons, state, notified_level FROM findings"
        " WHERE threat_key = ? AND watch_id = ? AND domain = 'security'",
        (key, watch_id),
    ).fetchone()
    reasons = json.dumps(verdict.reasons)
    if verdict.level is Level.DROP:
        if row is not None and row["state"] == "new":
            conn.execute("DELETE FROM findings WHERE id = ?", (row["id"],))
            return "dropped"
        return "same"
    if row is None:
        conn.execute(
            "INSERT INTO findings"
            " (threat_key, watch_id, domain, level, reasons, state, created_at, updated_at,"
            " origin) VALUES (?, ?, 'security', ?, ?, 'new', ?, ?, ?)",
            (key, watch_id, int(verdict.level), reasons, now, now, origin),
        )
        return "new"
    if row["level"] == int(verdict.level) and row["reasons"] == reasons:
        return "same"
    escalated = row["notified_level"] is not None and int(verdict.level) > row["notified_level"]
    state = "updated" if escalated else row["state"]
    conn.execute(
        "UPDATE findings SET level = ?, reasons = ?, state = ?, updated_at = ? WHERE id = ?",
        (int(verdict.level), reasons, state, now, row["id"]),
    )
    return "escalated" if escalated else "updated"


def score(
    conn: sqlite3.Connection,
    keys: Iterable[str],
    rules: RulesFile,
    watchlist: Watchlist,
    origin: Origin = "live",
    now: datetime | None = None,
) -> dict[str, int]:
    """Score the given threats against their matches. Returns counts per outcome."""
    moment = now or datetime.now(UTC)
    stamp = moment.isoformat()
    items = {i.id: i for i in watchlist.items}
    counts: dict[str, int] = {"new": 0, "updated": 0, "escalated": 0, "dropped": 0, "same": 0}
    keys = current_keys(conn, keys)
    # items with known installed versions get a version verdict (ADR-039)
    versioned = {r[0] for r in conn.execute(
        "SELECT watch_id FROM fleet_item_versions UNION SELECT watch_id FROM sbom_item_versions"
    )}  # fmt: skip
    versioned |= {i.id for i in watchlist.items if i.deployed and (i.deployed.version or i.deployed.probe)}
    # seen on one of your public IPs (ADR-044): internet-facing, whatever the watchlist says
    internet = {r[0] for r in conn.execute("SELECT watch_id FROM exposure_items")}
    conn.execute("BEGIN IMMEDIATE")
    try:
        for key in keys:
            base, text = threat_context(conn, key, moment)
            matches = conn.execute(
                "SELECT watch_id, version_verdict, how FROM matches WHERE threat_key = ?", (key,)
            ).fetchall()
            targets: list[tuple[str, WatchItem | None, str, str | None]] = [
                (m["watch_id"], items.get(m["watch_id"]), m["version_verdict"], m["how"]) for m in matches
            ] or [(NO_WATCH, None, "unknown", None)]
            seen = {t[0] for t in targets}
            # a match that disappeared (watchlist edit, a wrong match fixed) leaves a finding without
            # a match: drop it if unsent, close it if sent, so it leaves the open lists (ADR-081)
            stale = conn.execute(
                "SELECT watch_id, state FROM findings WHERE threat_key = ? AND domain = 'security'", (key,)
            ).fetchall()
            for watch_id, state in stale:
                if watch_id in seen:
                    continue
                if state in ("notified", "updated"):
                    conn.execute(
                        "UPDATE findings SET state = 'acked', acked_at = ?, acked_by = ?, updated_at = ?"
                        " WHERE threat_key = ? AND watch_id = ? AND domain = 'security'",
                        (stamp, CLOSED_BY, stamp, key, watch_id),
                    )
                    counts["dropped"] += 1
                else:
                    counts[_upsert(conn, key, watch_id, Verdict(Level.DROP), origin, stamp)] += 1
            events: list[Event] | None = None
            for watch_id, item, version_verdict, how in targets:
                if item is not None and item.id in versioned:
                    events = events if events is not None else events_of(conn, key)
                    version_verdict = item_verdict(conn, item, key, events)
                own = item_context(item, watchlist, text, version_verdict, how)
                if watch_id in internet:
                    own["exposure"] = "internet"
                ctx = {**rules.thresholds, **base, **own}
                verdict = evaluate(rules.security, rules.modifiers, ctx)
                counts[_upsert(conn, key, watch_id, verdict, origin, stamp)] += 1
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    log.info("scored", origin=origin, **counts)
    return counts
