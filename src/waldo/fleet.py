"""The Wazuh fleet (ADR-034): which CVEs on your hosts actually matter, and what to watch next.

Wazuh's detector knows what is installed and vulnerable on each agent but not whether a CVE is
exploited. Waldo knows that – CISA KEV, active exploitation, public exploits, EPSS – so the two
together give:

* instant alerts to the fleet channels when a CVE present on the fleet carries a chosen signal,
  once per CVE and signal; the first snapshot is history (no alerts), as with any source (ADR-026);
* a daily and a weekly fleet digest (``schedule.digest`` / ``schedule.weekly``): exploited CVEs on
  your hosts, the most widespread vulnerable packages, and – weekly – watchlist suggestions;
* watchlist suggestions: packages with CVEs on at least ``suggest_min_hosts`` hosts that no watch
  item covers, with a ready YAML snippet (``waldo fleet suggest``), never applied automatically.
"""

from __future__ import annotations

import html
import json
import re
import sqlite3
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

import httpx

from waldo.attacks import MIN_ATTACKS, attacked_since
from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, FleetRules, GoogleChatChannel, TelegramChannel
from waldo.cron import parse as parse_cron
from waldo.logs import get_logger
from waldo.match import CompiledItem
from waldo.notify.channels import SendError, not_configured, send_discord, send_telegram, send_text
from waldo.sources.base import FleetFix, FleetSnapshot

if TYPE_CHECKING:
    from waldo.sources.osv import OsvAsk

log = get_logger(__name__)

LAST_KEY = "fleet.last:"  # + daily | weekly
SEEDED_KEY = "fleet.seeded"
SIGNALS_KEY = "fleet.signals"
LATE_SIGNALS = {"attacked"}  # signals added after fleet alerts existed
STATS_KEY = "fleet.stats"
SEP = " | "
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
NO_FIX = "⏳ No fixed version yet (per OSV)"
GROUP_MAX = 40  # alerts sent in one cycle; the rest wait for the next
TOP = 15
SIGNAL_TEXT = {
    "kev": ("🔥", "in CISA KEV"),  # (icon, text); headline: "In CISA KEV, present on …"
    "exploited": ("🔥", "exploited in the wild"),
    "weaponized": ("💣", "public exploit"),
    "poc": ("🧪", "public PoC"),
    "epss": ("📈", "high EPSS"),
    "attacked": ("🎯", "attacked now (honeypots)"),
}
SIGNAL_ORDER = ["attacked", "kev", "exploited", "weaponized", "poc", "epss"]


# ---------------------------------------------------------------- storage


def store_fleet(conn: sqlite3.Connection, snapshot: FleetSnapshot, config: ConfigBundle | None = None) -> int:
    """Replace the fleet tables (inside the collector's transaction); returns the agent count."""
    conn.execute("DELETE FROM fleet_vulns")
    conn.executemany(
        "INSERT OR IGNORE INTO fleet_vulns (agent_id, agent_name, os, cve, package, version, package_type,"
        " severity, score, fixed_in, detected_at, inactive_kernel) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [(v.agent_id, v.agent_name, v.os, v.cve, v.package, v.version, v.package_type, v.severity,
          v.score, v.fixed_in, v.detected_at, int(v.inactive_kernel)) for v in snapshot.vulns],
    )  # fmt: skip
    conn.execute("DELETE FROM fleet_package_stats")
    conn.executemany(
        "INSERT OR IGNORE INTO fleet_package_stats (name, package_type, hosts, cves, worst)"
        " VALUES (?,?,?,?,?)",
        [(p.name, p.package_type, p.hosts, p.cves, p.worst) for p in snapshot.packages],
    )
    stats = {
        "agents": snapshot.agents, "cves": snapshot.cves, "detections": snapshot.detections,
        "kernels_known": int(snapshot.kernels_known),
        "inactive_kernel": sum(v.inactive_kernel for v in snapshot.vulns),
    }  # fmt: skip
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (STATS_KEY, json.dumps(stats)),
    )
    if snapshot.versions is not None:
        conn.execute("DELETE FROM fleet_package_versions")
        conn.executemany("INSERT OR REPLACE INTO fleet_package_versions (name, version, hosts)"
                         " VALUES (?, ?, ?)",
                         snapshot.versions)  # fmt: skip
    if config is not None:
        from waldo.epss import queue_rescore
        from waldo.versions import map_fleet_versions

        changed = map_fleet_versions(conn, config)
        if changed:  # their findings are scored again with the new versions (ADR-039)
            marks = ",".join("?" * len(changed))
            keys = [r[0] for r in conn.execute(
                f"SELECT DISTINCT threat_key FROM matches WHERE watch_id IN ({marks})", sorted(changed))]  # noqa: S608  # fmt: skip
            queue_rescore(conn, keys)
    # the patch deadline of a CVE on the fleet counts from when Waldo first saw it there (ADR-038)
    live = sorted({v.cve for v in snapshot.vulns if not v.inactive_kernel})
    conn.executemany("INSERT OR IGNORE INTO fleet_first_seen (cve, first_seen) VALUES (?, ?)",
                     [(cve, stamp_now()) for cve in live])  # fmt: skip
    conn.execute(
        "DELETE FROM fleet_first_seen WHERE cve NOT IN"
        " (SELECT cve FROM fleet_vulns WHERE inactive_kernel = 0)"
    )
    return snapshot.agents


def stamp_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class FleetOverdue:
    item: FleetCve
    deadline: date
    days: int
    kev: bool


def overdue_fleet(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[FleetOverdue]:
    """CVEs with exploitation signals still on the fleet past their deadline: rules.sla by CVSS,
    counted from when Waldo first saw them on a host, or the CISA KEV due date when earlier."""
    from waldo.reports import deadline, kev_due, level_of_cvss

    rules = config.rules.fleet
    if rules is None:
        return []
    first = {
        r[0]: datetime.fromisoformat(r[1])
        for r in conn.execute("SELECT cve, first_seen FROM fleet_first_seen")
    }
    keys = {r[0]: r[1] for r in conn.execute("SELECT ident, threat_key FROM threat_ids WHERE ident IN"
                                              " (SELECT cve FROM fleet_first_seen)")}  # fmt: skip
    today = now.date()
    out = []
    for item in fleet_cves(conn, rules):
        level = level_of_cvss(item.score)
        if level < config.rules.reminders.min_level or item.cve not in first:
            continue
        kev = "kev" in item.signals
        due = deadline(
            config,
            level,
            first[item.cve],
            kev_due(conn, keys[item.cve]) if kev and item.cve in keys else None,
        )
        if due is not None and due < today:
            out.append(FleetOverdue(item, due, (today - due).days, kev))
    return sorted(out, key=lambda o: (-o.days, -(o.item.score or 0)))


def fleet_focus(conn: sqlite3.Connection, rules: FleetRules | None) -> list[str]:
    """CVEs with a Waldo signal: the only ones whose detections are read from the indexer."""
    min_epss = rules.min_epss if rules is not None else FleetRules.model_fields["min_epss"].default
    rows = conn.execute(
        "SELECT i.ident FROM threat_ids i JOIN threats t ON t.key = i.threat_key"
        " WHERE i.ident LIKE 'CVE-%' AND (t.kev = 1 OR t.exploit_maturity != 'none'"
        " OR t.ssvc_exploitation = 'active' OR t.epss >= ?)"
        " UNION SELECT cve FROM epss_scores WHERE epss >= ?"
        " UNION SELECT cve FROM attack_signals WHERE attacks >= ? AND last_seen >= ?",
        (min_epss, min_epss, MIN_ATTACKS, attacked_since(datetime.now(UTC))),
    ).fetchall()
    return [r[0] for r in rows]


def fleet_as_of(conn: sqlite3.Connection, config: ConfigBundle) -> datetime | None:
    """When Wazuh last answered: the fleet view is a snapshot of that moment (ADR-057)."""
    ids = [s.id for s in config.sources.sources if s.type == "wazuh" and s.active]
    if not ids:
        return None
    marks = ",".join("?" * len(ids))
    row = conn.execute(
        f"SELECT max(last_ok_at) FROM sources_state WHERE source_id IN ({marks})",  # noqa: S608
        ids,
    ).fetchone()
    return datetime.fromisoformat(row[0]) if row and row[0] else None


def stale_note(as_of: datetime | None, now: datetime) -> str:
    """'' while the snapshot is fresh; ' (Wazuh data from 13 Dec)' when it is older than a day."""
    if as_of is None or now - as_of < timedelta(days=1):
        return ""
    return f" (Wazuh data from {as_of.day} {as_of.strftime('%b')})"


def fleet_stats(conn: sqlite3.Connection) -> dict[str, int]:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (STATS_KEY,)).fetchone()
    stats: dict[str, int] = json.loads(row[0]) if row else {}
    return stats


# ---------------------------------------------------------------- analysis


@dataclass
class FleetCve:
    cve: str
    signals: list[str]
    hosts: list[str]
    packages: list[str]  # "openssl 3.0.2"
    fixed_in: list[str]
    score: float | None
    epss: float | None
    title: str | None
    no_fix: bool = False  # OSV: the distribution or advisory has no fixed version yet (ADR-070)

    @property
    def rank(self) -> tuple[int, float, int]:
        first = min((SIGNAL_ORDER.index(s) for s in self.signals), default=len(SIGNAL_ORDER))
        return (first, -(self.score or 0), -len(self.hosts))


def _signals(row: sqlite3.Row, rules: FleetRules) -> list[str]:
    found = []
    if row["kev"]:
        found.append("kev")
    if row["ssvc_exploitation"] == "active" or row["exploit_maturity"] == "exploited":
        found.append("exploited")
    if row["exploit_maturity"] == "weaponized":
        found.append("weaponized")
    if row["exploit_maturity"] == "poc":
        found.append("poc")
    if row["epss"] is not None and row["epss"] >= rules.min_epss:
        found.append("epss")
    if row["attacked"]:
        found.append("attacked")
    return found


def package_label(name: str, version: str) -> str:
    """ "openssl 3.0.2"; Windows and macOS names often carry the version already."""
    name, version = " ".join(name.split()), version.strip()
    return name if not version or name.endswith(version) else f"{name} {version}"


def osv_asks(conn: sqlite3.Connection, now: datetime) -> list[OsvAsk]:
    """Fleet detections without a fixed version that OSV has not answered lately (ADR-070):
    no fix yet is asked again after a day, unknown after a week, a found fix after a month."""
    from waldo.sources.osv import OsvAsk, ecosystem_for

    day, week, month = ((now - timedelta(days=d)).isoformat() for d in (1, 7, 30))
    rows = conn.execute(
        "SELECT DISTINCT v.cve, v.package, v.version, v.package_type, v.os FROM fleet_vulns v"
        " LEFT JOIN fleet_fixes f ON f.cve = v.cve AND f.package = v.package AND f.version = v.version"
        " WHERE coalesce(v.fixed_in, '') = '' AND v.inactive_kernel = 0 AND (f.cve IS NULL"
        " OR (f.state = 'unfixed' AND f.checked_at < ?) OR (f.state = 'unknown' AND f.checked_at < ?)"
        " OR (f.state = 'fixed' AND f.checked_at < ?)) ORDER BY v.cve, v.package",
        (day, week, month),
    )
    seen: dict[tuple[str, str, str], OsvAsk] = {}
    for row in rows:
        eco = ecosystem_for(row["package_type"], row["os"])
        key = (row["cve"], row["package"], row["version"])
        if eco and key not in seen:
            seen[key] = OsvAsk(row["cve"], row["package"], row["version"], eco)
    return list(seen.values())


def store_fixes(conn: sqlite3.Connection, fixes: Sequence[FleetFix], stamp: str) -> None:
    """OSV's answers (inside the collector's transaction); answers for detections gone are dropped."""
    conn.executemany(
        "INSERT OR REPLACE INTO fleet_fixes (cve, package, version, state, fixed, advisory, checked_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(f.cve, f.package, f.version, f.state, f.fixed, f.advisory, stamp) for f in fixes],
    )
    conn.execute(
        "DELETE FROM fleet_fixes WHERE NOT EXISTS (SELECT 1 FROM fleet_vulns v WHERE v.cve = fleet_fixes.cve"
        " AND v.package = fleet_fixes.package AND v.version = fleet_fixes.version)"
    )


def fixed_label(version: str) -> str:
    return version.removeprefix("0:")  # the Debian epoch 0 is the default; it only adds noise


def fleet_cves(conn: sqlite3.Connection, rules: FleetRules, *, only_signals: bool = True) -> list[FleetCve]:
    """CVEs present on the fleet with Waldo's signals; the most dangerous first."""
    threats = {
        row["cve"]: row
        for row in conn.execute(
            "SELECT v.cve, t.kev, t.ssvc_exploitation, t.exploit_maturity, coalesce(t.epss, s.epss) AS epss,"
            " (SELECT 1 FROM attack_signals a WHERE a.cve = v.cve AND a.attacks >= 10"
            " AND a.last_seen >= datetime('now', '-7 days')) AS attacked,"
            " t.title FROM (SELECT DISTINCT cve FROM fleet_vulns WHERE inactive_kernel = 0) v"
            " LEFT JOIN threat_ids i ON i.ident = v.cve LEFT JOIN threats t ON t.key = i.threat_key"
            " LEFT JOIN epss_scores s ON s.cve = v.cve"
        )
    }
    hosts: dict[str, set[str]] = {}
    packages: dict[str, set[str]] = {}
    fixed: dict[str, set[str]] = {}
    scores: dict[str, float] = {}
    rows = conn.execute(
        "SELECT cve, agent_name, package, version, fixed_in, score FROM fleet_vulns WHERE inactive_kernel = 0"
    )
    for row in rows:
        cve = row["cve"]
        hosts.setdefault(cve, set()).add(row["agent_name"])
        packages.setdefault(cve, set()).add(package_label(row["package"], row["version"]))
        if row["fixed_in"]:
            fixed.setdefault(cve, set()).add(fixed_label(row["fixed_in"]))
        if row["score"] is not None:
            scores[cve] = max(scores.get(cve, 0.0), row["score"])
    unfixed: set[str] = set()
    for row in conn.execute(
        "SELECT f.cve, f.state, f.fixed FROM fleet_fixes f JOIN fleet_vulns v ON v.cve = f.cve"
        " AND v.package = f.package AND v.version = f.version"
        " WHERE coalesce(v.fixed_in, '') = '' AND v.inactive_kernel = 0"
    ):
        if row["state"] == "fixed" and row["fixed"]:
            fixed.setdefault(row["cve"], set()).add(fixed_label(row["fixed"]))
        elif row["state"] == "unfixed":
            unfixed.add(row["cve"])
    out = []
    for cve, row in threats.items():
        signals = _signals(row, rules)
        if only_signals and not signals:
            continue
        out.append(FleetCve(
            cve=cve, signals=signals, hosts=sorted(hosts[cve]), packages=sorted(packages[cve])[:3],
            fixed_in=sorted(fixed.get(cve, ())), score=scores.get(cve), epss=row["epss"], title=row["title"],
            no_fix=cve in unfixed and cve not in fixed,
        ))  # fmt: skip
    return sorted(out, key=lambda c: c.rank)


def signal_text(signals: list[str]) -> str:
    """Display: a CISA KEV entry is exploited by definition, so that one is not repeated."""
    shown = [s for s in signals if not (s == "exploited" and "kev" in signals)]
    return ", ".join(SIGNAL_TEXT[s][1] for s in shown)


def queue_alerts(conn: sqlite3.Connection, rules: FleetRules, now: datetime) -> int:
    """Record a pending alert for every new (CVE, signal) on the fleet; the first snapshot is seed."""
    seeded = conn.execute("SELECT 1 FROM meta WHERE key = ?", (SEEDED_KEY,)).fetchone() is not None
    # a source that just brought its history (CIRCL's first run, ADR-068) turns signals on for many old
    # CVEs at once: history, not news – recorded silently like the first snapshot
    quiet = conn.execute("SELECT value FROM meta WHERE key = 'fleet.quiet_sources'").fetchone()
    history = bool(quiet and json.loads(quiet[0]))
    status = "pending" if seeded and not history else "seed"
    # A signal whose data was not there before (attacked, ADR-046: added later, and empty until
    # the honeypot feed has loaded) starts as history: no burst of old CVEs on its first day.
    live = {sig for sig in rules.alert_on if _signal_live(conn, sig)}
    stored = conn.execute("SELECT value FROM meta WHERE key = ?", (SIGNALS_KEY,)).fetchone()
    before = set(json.loads(stored[0])) if stored else set(rules.alert_on) - LATE_SIGNALS
    new_signals = live - before if seeded else set()
    queued = 0
    for item in fleet_cves(conn, rules):
        known = {r[0] for r in conn.execute("SELECT signal FROM fleet_alerts WHERE cve = ?", (item.cve,))}
        fresh = [sig for sig in item.signals if sig in rules.alert_on and sig not in known]
        for signal in (sig for sig in fresh if sig in new_signals):
            conn.execute(
                "INSERT INTO fleet_alerts (cve, signal, created_at, status, hosts) VALUES (?,?,?,?,?)",
                (item.cve, signal, now.isoformat(), "seed", len(item.hosts)),
            )
        fresh = [sig for sig in fresh if sig not in new_signals]
        # one message per CVE: the strongest new signal is sent, the others are named in it
        # (a KEV entry is usually "exploited" too)
        for idx, signal in enumerate(fresh):
            conn.execute(
                "INSERT INTO fleet_alerts (cve, signal, created_at, status, hosts) VALUES (?,?,?,?,?)",
                (item.cve, signal, now.isoformat(), status if idx == 0 else "merged", len(item.hosts)),
            )
        queued += bool(fresh)
    if not seeded:
        conn.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (SEEDED_KEY, now.isoformat()))
    if history:
        conn.execute("DELETE FROM meta WHERE key = 'fleet.quiet_sources'")
        log.info("fleet signals from new history recorded silently", sources=json.loads(quiet[0]))
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                 (SIGNALS_KEY, json.dumps(sorted(live | before))))  # fmt: skip
    return queued if seeded and not history else 0


def _signal_live(conn: sqlite3.Connection, signal: str) -> bool:
    """Whether the data behind a signal exists yet."""
    if signal == "attacked":
        return conn.execute("SELECT 1 FROM attack_signals LIMIT 1").fetchone() is not None
    return True


KERNEL_PACKAGE = re.compile(
    r"^linux-(?:image|modules|headers|aws|azure|gcp|generic|lowlatency|oem|hwe|signed|tools)\b"
)


def family(name: str) -> str:
    """One product behind distro package names: python3-pip and pip, libde265-0, imagemagick-6-common."""
    n = name.lower().strip()
    n = re.sub(r"^python3?-", "", n)
    n = re.sub(r"-(?:common|data|bin|utils|tools|dev|doc|core|libs)$", "", n)
    n = re.sub(r"^(lib[a-z][a-z0-9+]*?)-\d+(?:\.\d+)*[a-z]?$", r"\1", n)  # libde265-0; not libxml2
    n = re.sub(r"-\d+(?:\.\d+)*$", "", n)
    return n or name.lower()


@dataclass
class Suggestion:
    package: str  # the family name
    hosts: int  # the most hosts of any member package
    cves: int
    worst: float | None
    members: list[str] = field(default_factory=list)

    def yaml(self) -> str:
        from waldo.reports import watch_yaml

        category = "library" if self.package.startswith("lib") else "service"
        names = sorted({self.package, *self.members})
        why = (
            f"on {self.hosts} of your hosts with {self.cves} CVEs (Wazuh): {', '.join(sorted(self.members))}"
        )
        return watch_yaml(self.package, why, category=category, aliases=names)


def suggestions(conn: sqlite3.Connection, config: ConfigBundle, min_hosts: int) -> list[Suggestion]:
    """Widespread vulnerable packages on the fleet that no watch item covers, one per product.
    Kernels are left out: they belong to the OS items (ubuntu-linux and the like)."""
    items = [CompiledItem(i) for i in config.watchlist.items if i.active]
    rows = conn.execute(
        "SELECT name, hosts, cves, worst FROM fleet_package_stats WHERE hosts >= ?"
        " ORDER BY hosts DESC, cves DESC",
        (min_hosts,),
    ).fetchall()
    groups: dict[str, Suggestion] = {}
    for row in rows:
        name = row["name"]
        if KERNEL_PACKAGE.match(name.lower()) or any(
            ci.text_hit(name) or ci.text_hit(family(name)) for ci in items
        ):
            continue
        tip = groups.setdefault(family(name), Suggestion(family(name), 0, 0, None))
        tip.members.append(name)
        tip.hosts = max(tip.hosts, row["hosts"])
        tip.cves = max(tip.cves, row["cves"])
        tip.worst = max((w for w in (tip.worst, row["worst"]) if w is not None), default=None)
    return sorted(groups.values(), key=lambda t: (-t.hosts, -t.cves))


# ---------------------------------------------------------------- messages


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def _hosts(item: FleetCve, rules: FleetRules) -> str:
    count = _n(len(item.hosts), "host")
    if not rules.show_hosts or rules.max_hosts == 0:
        return count
    shown = ", ".join(item.hosts[: rules.max_hosts])
    more = f" +{len(item.hosts) - rules.max_hosts}" if len(item.hosts) > rules.max_hosts else ""
    return f"{count}: {shown}{more}"


def _nvd(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve}"


KERNEL_PREAMBLE = re.compile(
    r"^\s*In the Linux kernel, the following vulnerability has been resolved:\s*", re.IGNORECASE
)
HEADLINE_MAX = 140
GROUP_BUDGET = 3500  # characters of one grouped alert message (Telegram allows 4096)


def headline(title: str | None, limit: int = HEADLINE_MAX) -> str:
    """One readable line from a CVE title or description: the kernel's stock preamble goes, then the
    first line and its first sentence; a long one is cut at a word, with an ellipsis."""
    text = KERNEL_PREAMBLE.sub("", title or "")
    text = next((line.strip() for line in text.splitlines() if line.strip()), "")
    text = re.split(r"(?<=[.!?])\s+(?=[A-Z])", text, maxsplit=1)[0]
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rsplit(" ", 1)[0].rstrip(",;:-")
    return cut + "…"


def evidence(conn: sqlite3.Connection, cve: str, signals: Sequence[str]) -> list[str]:
    """Who says the CVE is exploited, as HTML links: KEV, CISA's SSVC, CIRCL sightings (ADR-068)."""
    from waldo.correlate import events_of

    row = conn.execute("SELECT threat_key FROM threat_ids WHERE ident = ?", (cve,)).fetchone()
    out: list[str] = []
    if "kev" in signals:
        out.append(f'<a href="{KEV_URL}?search_api_fulltext={cve}">CISA KEV</a>')
    if row is None:
        return out
    for event in events_of(conn, row[0]):
        if str(event.ssvc.get("Exploitation", "")).lower() != "active":
            continue
        if event.summary and "(CIRCL" in event.summary:
            who = event.summary.partition(": ")[2].partition(" (CIRCL")[0] or "CIRCL"
            label = f'<a href="{event.url}">{html.escape(who)} (CIRCL)</a>' if event.url else html.escape(who)
        elif event.summary and event.summary.startswith("Exploited: "):  # EUVD, VulnCheck KEV (ADR-073)
            who = event.summary.removeprefix("Exploited: ").split(",")[0].split(";")[0].rstrip(".")
            label = f'<a href="{event.url}">{html.escape(who)}</a>' if event.url else html.escape(who)
        else:
            label = "CISA SSVC: active"
        if label not in out:
            out.append(label)
    return out


def _signal_title(signal: str) -> tuple[str, str]:
    icon, text = SIGNAL_TEXT[signal]
    return icon, text[0].upper() + text[1:]


def _where(item: FleetCve) -> str:
    return f"{html.escape(', '.join(item.packages))}{SEP}{_n(len(item.hosts), 'host')}"


def alert_text(item: FleetCve, signal: str, rules: FleetRules, proof: Sequence[str] = ()) -> str:
    """One CVE: what, where, how bad, who says so, what fixes it."""
    icon, title = _signal_title(signal)
    lines = [f'{icon} <b>{html.escape(title)}</b>{SEP}<a href="{_nvd(item.cve)}">{item.cve}</a>']
    if line := headline(item.title):
        lines.append(f"<i>{html.escape(line)}</i>")
    lines.append("")
    lines.append(f"📦 {_where(item)}")
    if rules.show_hosts and rules.max_hosts:
        lines.append(f"🖥 {html.escape(_hosts(item, rules).partition(': ')[2])}")
    facts = [f"CVSS {item.score:.1f}" if item.score else None,
             f"EPSS {item.epss:.0%}" if item.epss and item.epss >= 0.01 else None]  # fmt: skip
    if any(facts):
        lines.append("📊 " + SEP.join(f for f in facts if f))
    others = [x for x in item.signals if x != signal and not (x == "exploited" and "kev" in item.signals)]
    if others:
        lines.append("⚠️ Also: " + signal_text(others).replace(", ", SEP))
    if proof:
        lines.append("🔎 Source: " + SEP.join(proof))
    if item.fixed_in:
        lines.append(f"✅ Fixed in: {html.escape(', '.join(item.fixed_in[:3]))}")
    elif item.no_fix:
        lines.append(NO_FIX)
    return "\n".join(lines)


def group_texts(
    entries: Sequence[tuple[FleetCve, str, Sequence[str]]], rules: FleetRules, budget: int = GROUP_BUDGET
) -> list[str]:
    """Several new alerts of one cycle as few messages: a short block per CVE, strongest first."""
    blocks = []
    for item, signal, proof in entries:
        icon, title = _signal_title(signal)
        head = f'{icon} <a href="{_nvd(item.cve)}">{item.cve}</a>{SEP}{html.escape(title)}'
        if item.score:
            head += f"{SEP}CVSS {item.score:.1f}"
        block = [head]
        if line := headline(item.title, 110):
            block.append(f"<i>{html.escape(line)}</i>")
        block.append(f"📦 {_where(item)}")
        if proof:
            block.append("🔎 " + SEP.join(proof))
        if item.fixed_in:
            block.append(f"✅ Fixed in: {html.escape(', '.join(item.fixed_in[:2]))}")
        elif item.no_fix:
            block.append(NO_FIX)
        blocks.append("\n".join(block))
    total = len(blocks)
    texts: list[str] = []
    part: list[str] = []
    size = 0
    for chunk in blocks:
        if part and size + len(chunk) + 2 > budget:
            texts.append("\n\n".join(part))
            part, size = [], 0
        part.append(chunk)
        size += len(chunk) + 2
    if part:
        texts.append("\n\n".join(part))
    head = f"🚨 <b>{_n(total, 'new signal')} on your hosts</b>"
    return [
        f"{head}{f' ({i}/{len(texts)})' if len(texts) > 1 else ''}\n\n{text}"
        for i, text in enumerate(texts, 1)
    ]


def _line(item: FleetCve, rules: FleetRules) -> str:
    icon = SIGNAL_TEXT[item.signals[0]][0] if item.signals else "•"
    pkg = item.packages[0] if item.packages else ""
    tail = [SIGNAL_TEXT[item.signals[0]][1]] if item.signals else []
    if item.score:
        tail.append(f"CVSS {item.score:.1f}")
    count = _n(len(item.hosts), "host")
    return (f'{icon} <a href="{_nvd(item.cve)}">{item.cve}</a> {html.escape(pkg)} – {count}'
            + html.escape(SEP + SEP.join(tail) if tail else ""))  # fmt: skip


def digest_text(conn: sqlite3.Connection, config: ConfigBundle, rules: FleetRules, *, weekly: bool,
                today: date) -> str:  # fmt: skip
    stats = fleet_stats(conn)
    risky = fleet_cves(conn, rules)
    title = "Weekly fleet report" if weekly else "Fleet digest"
    lines = [
        f"<b>🛡 {title}{SEP}{today.strftime('%a')} {today.day} {today.strftime('%b')}</b>",
        f"{_n(stats.get('agents', 0), 'agent')}{SEP}{_n(stats.get('cves', 0), 'CVE')}"
        f"{SEP}{_n(stats.get('detections', 0), 'detection')}{SEP}{len(risky)} with exploitation signals",
    ]
    overdue = overdue_fleet(conn, config, datetime.combine(today, datetime.min.time(), UTC))
    if overdue:
        lines.append(
            f"⏰ {len(overdue)} overdue: past the SLA or the CISA KEV due date and still on the hosts"
        )
    if stats.get("inactive_kernel"):
        lines.append(f"<i>Left out: {_n(stats['inactive_kernel'], 'detection')} in installed kernels"
                     " that are not running</i>")  # fmt: skip
    if risky:
        lines += ["", "<b>🔥 Exploited or likely to be (fix first)</b>"]
        lines += [_line(i, rules) for i in risky[:TOP]]
        if len(risky) > TOP:
            lines.append(f"• +{len(risky) - TOP} more: waldo fleet show")
    if weekly and overdue:
        lines += ["", "<b>⏰ Overdue: still on the hosts</b>"]
        for o in overdue[:TOP]:
            pkg = o.item.packages[0] if o.item.packages else ""
            due = (
                f"KEV due {o.deadline.day} {o.deadline.strftime('%b')}"
                if o.kev
                else f"due {o.deadline.day} {o.deadline.strftime('%b')}"
            )
            lines.append(f'⏰ <a href="{_nvd(o.item.cve)}">{o.item.cve}</a> {html.escape(pkg)} – '
                         f"{_n(len(o.item.hosts), 'host')}{SEP}{o.days} days over{SEP}{due}")  # fmt: skip
        if len(overdue) > TOP:
            lines.append(f"• +{len(overdue) - TOP} more: waldo overdue --fleet")
    widespread = conn.execute(
        "SELECT name AS package, hosts, cves, worst FROM fleet_package_stats"
        " ORDER BY hosts DESC, cves DESC LIMIT 8"
    ).fetchall()
    if widespread:
        lines += ["", "<b>📦 Most widespread vulnerable packages</b>"]
        lines += [f"• {html.escape(r['package'])} – {_n(r['hosts'], 'host')}, {_n(r['cves'], 'CVE')}"
                  + (f", max CVSS {r['worst']:.1f}" if r["worst"] else "") for r in widespread]  # fmt: skip
    if weekly and (tips := suggestions(conn, config, rules.suggest_min_hosts)):
        lines += ["", "<b>💡 Not in your watchlist yet</b>"]
        lines += [
            f"• {html.escape(s.package)} – {_n(s.hosts, 'host')}, {_n(s.cves, 'CVE')}" for s in tips[:8]
        ]
        lines.append("<i>YAML for the watchlist: waldo fleet suggest</i>")
    text = "\n".join(lines)
    # Telegram's limit is 4096: drop whole lines (each closes its own tags) rather than cut one
    while len(text) > 4000:
        lines.pop(-2 if lines[-1].startswith("<i>") else -1)
        text = "\n".join(lines)
    return text


# ---------------------------------------------------------------- sending


def _send(client: httpx.Client, config: ConfigBundle, ref: str, text: str) -> None:
    channel_id, _, topic = ref.partition(":")
    channel = config.channels.get(channel_id)
    if not isinstance(
        channel, TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel
    ) or not_configured(channel):
        raise SendError(f"channel {ref} is not configured", permanent=True)
    if isinstance(channel, EmailChannel | GoogleChatChannel):
        send_text(client, channel, {"text": text})
        return
    if isinstance(channel, TelegramChannel):
        payload = {"text": text, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}
        send_telegram(client, channel, payload, topic=topic or None)
        return
    md = re.sub(r'<a href="([^"]+)">([^<]+)</a>', r"[\2](\1)", text)
    md = re.sub(r"</?b>", "**", md).replace("<i>", "*").replace("</i>", "*")
    md = html.unescape(re.sub(r"<[^>]+>", "", md))
    title, _, body = md.partition("\n")
    # an embed title shows no Markdown: the link goes to the embed's url, the text stays
    link = re.search(r"\[[^\]]+\]\(([^)]+)\)", title)
    title = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", title).replace("**", "")
    embed = {"title": title[:256], "description": body.strip("\n")[:4096], "color": 0x3E63DD}
    if link:
        embed["url"] = link.group(1)
    send_discord(client, channel, {"username": channel.username, "allowed_mentions": {"parse": []},
                                   "embeds": [embed]})  # fmt: skip


@dataclass
class FleetReport:
    alerts: int = 0
    digests: list[str] = field(default_factory=list)


def _put_last(conn: sqlite3.Connection, kind: str, now: datetime) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY + kind, now.isoformat()),
    )


def _due(config: ConfigBundle, expr: str | None, last: str | None, now: datetime) -> bool:
    if not expr:
        return False
    tz = ZoneInfo(config.rules.schedule.timezone)
    slot = parse_cron(expr).previous(now.astimezone(tz).replace(tzinfo=None))
    return slot is not None and (last is None or datetime.fromisoformat(last) < slot.replace(tzinfo=tz))


def run_fleet(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    *,
    sleep: Callable[[float], None] = time.sleep,
    force: str | None = None,
) -> FleetReport:
    """Alerts for new signals on the fleet, then the daily and weekly digests when due."""
    rules = config.rules.fleet
    report = FleetReport()
    if rules is None or not fleet_stats(conn):
        return report
    conn.execute("BEGIN IMMEDIATE")
    queue_alerts(conn, rules, now)
    conn.execute("COMMIT")
    by_cve = {c.cve: c for c in fleet_cves(conn, rules)}
    pending = conn.execute(
        "SELECT cve, signal FROM fleet_alerts WHERE status = 'pending' ORDER BY created_at"
    ).fetchall()
    ready: list[tuple[FleetCve, str, list[str]]] = []
    for row in pending[:GROUP_MAX]:
        item = by_cve.get(row["cve"])
        if item is None:  # fixed meanwhile
            conn.execute("UPDATE fleet_alerts SET status = 'gone' WHERE cve = ? AND signal = ?", tuple(row))
            continue
        ready.append((item, row["signal"], evidence(conn, item.cve, item.signals)))
    if ready:
        # one CVE gets its full card; several new ones in a cycle go out together (ADR-069)
        texts = (
            [alert_text(ready[0][0], ready[0][1], rules, ready[0][2])]
            if len(ready) == 1
            else group_texts(sorted(ready, key=lambda r: r[0].rank), rules)
        )
        try:
            for ref in rules.channels:
                for text in texts:
                    _send(client, config, ref, text)
                    sleep(1.0)
        except SendError as exc:
            log.warning("fleet alerts failed", count=len(ready), error=str(exc))
        else:
            sent = "UPDATE fleet_alerts SET status = 'sent', sent_at = ? WHERE cve = ? AND signal = ?"
            for item, signal, _ in ready:
                conn.execute(sent, (now.isoformat(), item.cve, signal))
            report.alerts += len(ready)
    today = now.astimezone(ZoneInfo(config.rules.schedule.timezone)).date()
    for kind, expr in (("daily", config.rules.schedule.digest), ("weekly", config.rules.schedule.weekly)):
        last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY + kind,)).fetchone()
        if last is None and force != kind:
            # the first data starts the schedule; no digest at once (waldo fleet digest --send for that)
            _put_last(conn, kind, now)
            continue
        if force != kind and not _due(config, expr, last[0] if last else None, now):
            continue
        text = digest_text(conn, config, rules, weekly=kind == "weekly", today=today)
        try:
            for ref in rules.channels:
                _send(client, config, ref, text)
                sleep(1.0)
        except SendError as exc:
            log.warning("fleet digest failed", kind=kind, error=str(exc))
            continue
        _put_last(conn, kind, now)
        report.digests.append(kind)
    return report
