"""Patch reminders, the weekly report and watchlist suggestions (ADR-038).

* **Overdue** – a watchlist finding at or above ``rules.reminders.min_level`` that nobody marked
  Done, past its deadline: ``rules.sla`` for its level counted from when Waldo found it, or the
  CISA KEV due date when that is earlier. Snoozed findings and muted watch items wait. On the
  Wazuh fleet the same deadline counts from when Waldo first saw the CVE on a host, and a CVE
  stays overdue until Wazuh no longer finds it – no button needed (see ``fleet.py``).
* **Weekly report** – on ``schedule.weekly`` to ``rules.weekly_report.channels``: the week's
  findings by level, what was marked Done, what is overdue, source health, and a second message
  with watchlist suggestions as ready YAML.
* **Suggestions** – products worth adding to the watchlist, from three angles: vulnerable
  packages on the Wazuh fleet, exploited products of vendors you already watch, and products
  added to CISA KEV this month. ``waldo suggest`` prints them; ``--dismiss`` hides one for good.
  Nothing is ever added automatically.
"""

from __future__ import annotations

import html
import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import httpx

from waldo.audience import is_private
from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
from waldo.core.models import Level
from waldo.correlate import events_of
from waldo.cron import parse as parse_cron
from waldo.logs import get_logger
from waldo.match import CompiledItem, norm_vendor, purl_base
from waldo.notify.channels import SendError, not_configured, send_discord, send_telegram, send_text
from waldo.sbom import SbomSummary

log = get_logger(__name__)

SEP = " | "
LAST_KEY = "report.last:weekly"
ICON = {Level.CRITICAL: "🔴", Level.HIGH: "🟠", Level.MEDIUM: "🟡", Level.LOW: "⚪", Level.INFO: "▫️"}
TOP = 12


# ---------------------------------------------------------------- deadlines


def kev_due(conn: sqlite3.Connection, threat_key: str) -> date | None:
    return next((e.kev.due_date for e in events_of(conn, threat_key) if e.kev and e.kev.due_date), None)


def deadline(config: ConfigBundle, level: Level, since: datetime, due: date | None) -> date | None:
    """The earlier of the SLA for the level and the CISA KEV due date."""
    sla = config.rules.sla.get(level.name)
    by_sla = (since + sla).date() if sla is not None else None
    if due is not None and due < since.date():
        due = since.date()  # CISA's date passed before Waldo found it: due from that day, not years ago
    dates = [d for d in (by_sla, due) if d is not None]
    return min(dates) if dates else None


def level_of_cvss(score: float | None) -> Level:
    if score is None:
        return Level.MEDIUM
    return (
        Level.CRITICAL
        if score >= 9
        else Level.HIGH
        if score >= 7
        else Level.MEDIUM
        if score >= 4
        else Level.LOW
    )


@dataclass
class Overdue:
    finding_id: int
    key: str
    watch_id: str
    level: Level
    title: str
    deadline: date
    days: int
    kev: bool


def overdue_findings(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[Overdue]:
    """Watchlist findings past their deadline that nobody marked Done; the most overdue first."""
    today = now.date()
    silenced = {r[0] for r in conn.execute("SELECT watch_id FROM mutes WHERE until > ?", (now.isoformat(),))}
    rows = conn.execute(
        "SELECT f.id, f.threat_key, f.watch_id, f.level, f.created_at, f.snooze_until, t.title, t.kev"
        " FROM findings f JOIN threats t ON t.key = f.threat_key WHERE f.domain = 'security'"
        " AND f.state NOT IN ('acked', 'muted') AND f.origin != 'seed' AND f.level >= ?",
        (int(config.rules.reminders.min_level),),
    ).fetchall()
    out = []
    for row in rows:
        if row["watch_id"] in silenced or (row["snooze_until"] and row["snooze_until"] > now.isoformat()):
            continue
        level = Level(row["level"])
        since = datetime.fromisoformat(row["created_at"])
        by_sla = deadline(config, level, since, None)
        if not row["kev"] and (by_sla is None or by_sla >= today):
            continue  # cheap path: no KEV due date to look up
        due = deadline(config, level, since, kev_due(conn, row["threat_key"]) if row["kev"] else None)
        if due is None or due >= today:
            continue
        title = row["title"] or row["threat_key"]
        days = (today - due).days
        out.append(
            Overdue(row["id"], row["threat_key"], row["watch_id"], level, title, due, days, bool(row["kev"]))
        )
    return sorted(out, key=lambda o: (-o.level, -o.days))


# ---------------------------------------------------------------- suggestions


@dataclass
class _Hit:
    vendor: str
    product: str
    cpes: set[str] = field(default_factory=set)
    cves: list[str] = field(default_factory=list)
    kev: int = 0


@dataclass
class Suggestion:
    key: str  # for --dismiss
    angle: str  # fleet | vendor | kev
    name: str
    why: str
    vendor: str | None = None
    product: str | None = None
    cpes: list[str] = field(default_factory=list)
    package: str | None = None
    purl: str | None = None  # SBOM suggestions: the component's purl base

    def yaml(self) -> str:
        aliases = [self.product or self.package or self.name]
        library = self.purl is not None or (self.package or "").startswith("lib")
        vendors = [self.vendor] if self.vendor else []
        category = "library" if library else "service"
        purls = [self.purl] if self.purl else None
        return watch_yaml(self.name, self.why, category=category, aliases=aliases, vendors=vendors,
                          cpes=self.cpes, purls=purls)  # fmt: skip


def regex_words(text: str) -> str:
    """A readable regex for literal words: only regex metacharacters are escaped (not - or space)."""
    return re.sub(r"([.^$*+?{}\[\]\\|()])", r"\\\1", text.lower())


def watch_yaml(name: str, why: str, *, category: str = "service", aliases: list[str],
               vendors: list[str] | None = None, cpes: list[str] | None = None,
               purls: list[str] | None = None) -> str:  # fmt: skip
    """A paste-ready watchlist item."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "item"
    lines = [
        f"# {why}",
        f"- id: {slug}",
        f'  name: "{name}"',
        f"  category: {category}              # verify",
        "  match:",
    ]
    if vendors:
        lines.append("    vendors: [" + ", ".join(f'"{v}"' for v in vendors) + "]")
    if cpes:
        lines.append("    cpe: [" + ", ".join(f'"{c}"' for c in cpes[:3]) + "]")
    if purls:
        lines.append("    purl: [" + ", ".join(f'"{p}"' for p in purls[:3]) + "]")
    lines.append("    aliases: [" + ", ".join(f"'\\b{regex_words(a)}\\b'" for a in aliases[:4]) + "]")
    return "\n".join(lines)


def _vendor_product(conn: sqlite3.Connection, key: str) -> tuple[str, str, list[str]] | None:
    """The record's vendor and product – CISA KEV's spelling first, it is the most readable – with
    vendor:product CPE pairs of that vendor only."""
    events = events_of(conn, key)
    events.sort(key=lambda e: e.kev is None)  # the KEV entry first
    for event in events:
        candidates = [(event.vendor, event.product)] + [(a.vendor, a.product) for a in event.affected]
        for vendor, product in candidates:
            if not (vendor and product) or vendor.lower() in ("n/a", "unknown") or product.lower() == "n/a":
                continue
            mine = norm_vendor(vendor)
            cpes = [c for e in events for c in [*e.cpes, *(x for a in e.affected for x in a.cpes)]]
            pairs = sorted({":".join(c.split(":")[3:5]) for c in cpes if c.count(":") >= 5
                            and (norm_vendor(c.split(":")[3]).startswith(mine[:4]))})  # fmt: skip
            return vendor.strip(), product.strip(), pairs
    return None


def display_name(vendor: str, product: str) -> str:
    """ "F5 BIG-IP"; a product that already starts with its vendor stays as it is (Drupal, F5 AI …)."""
    return product if norm_vendor(product).startswith(norm_vendor(vendor)) else f"{vendor} {product}"


def suggest(
    conn: sqlite3.Connection, config: ConfigBundle, now: datetime, days: int = 30
) -> list[Suggestion]:
    """What to consider adding to the watchlist; dismissed ones and covered products are left out."""
    from waldo.fleet import suggestions as fleet_suggestions

    items = [CompiledItem(i) for i in config.watchlist.items if i.active]
    watched_vendors = {v for ci in items for v in ci.vendors}
    dismissed = {r[0] for r in conn.execute("SELECT key FROM suggestions_dismissed")}
    out: list[Suggestion] = []
    if config.rules.fleet is not None:
        for tip in fleet_suggestions(conn, config, config.rules.fleet.suggest_min_hosts)[:8]:
            why = (
                f"on {tip.hosts} of your hosts with {tip.cves} CVEs (Wazuh): {', '.join(sorted(tip.members))}"
            )
            out.append(Suggestion(f"fleet:{tip.package}", "fleet", tip.package, why, package=tip.package))
    if config.rules.sbom is not None:
        out += _sbom_suggestions(conn, config, now)
    cutoff = (now - timedelta(days=days)).isoformat()
    rows = conn.execute(
        "SELECT t.key, t.kev, t.kev_added_at FROM threats t WHERE NOT EXISTS"
        " (SELECT 1 FROM matches m WHERE m.threat_key = t.key) AND ((t.kev = 1 AND t.kev_added_at >= ?)"
        " OR (t.exploit_maturity IN ('exploited', 'weaponized') AND t.published_at >= ?))",
        (cutoff, cutoff),
    ).fetchall()
    found: dict[tuple[str, str], _Hit] = {}
    for row in rows:
        vp = _vendor_product(conn, row["key"])
        if vp is None:
            continue
        vendor, product, cpes = vp
        if any(ci.text_hit(f"{vendor} {product}") for ci in items):
            continue
        hit = found.setdefault((norm_vendor(vendor), product.lower()), _Hit(vendor, product))
        hit.cpes |= set(cpes)
        hit.cves.append(row["key"])
        hit.kev += int(row["kev"])
    for hit in sorted(found.values(), key=lambda h: (-len(h.cves), -h.kev)):
        cves = sorted(hit.cves)
        mine = norm_vendor(hit.vendor)
        same_vendor = any(v and (mine.startswith(v) or v.startswith(mine)) for v in watched_vendors)
        angle = "vendor" if same_vendor else "kev"
        count = f"{len(cves)} CVE{'s' if len(cves) > 1 else ''} {'in CISA KEV' if hit.kev else 'exploited'}"
        why = f"{count} in {days} days ({', '.join(cves[:3])})"
        if same_vendor:
            why = f"{hit.vendor} is in your watchlist; {hit.product}: {why}"
        key = f"{angle}:{mine}:{hit.product.lower()}"
        out.append(Suggestion(key, angle, display_name(hit.vendor, hit.product), why, vendor=hit.vendor,
                              product=hit.product, cpes=sorted(hit.cpes)))  # fmt: skip
    order = {"fleet": 0, "sbom": 1, "vendor": 2, "kev": 3}
    out = [s for s in out if s.key not in dismissed]
    kev_shown = [s for s in out if s.angle == "kev"][:8]  # the widest angle: only the top
    return sorted([s for s in out if s.angle != "kev"] + kev_shown, key=lambda s: order[s.angle])


def _sbom_suggestions(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[Suggestion]:
    """Components in your SBOMs with an attacked / KEV / exploited advisory that no watch item covers."""
    from waldo.sbom import SbomFinding, owns_component, sbom_findings, source_label

    items = [i for i in config.watchlist.items if i.active]
    found: dict[str, list[SbomFinding]] = {}
    for f in sbom_findings(conn, now):
        if f.strong and f.purl and not any(owns_component(i, f.name, f.purl) for i in items):
            found.setdefault(purl_base(f.purl), []).append(f)
    out = []
    for base, findings in list(found.items())[:8]:
        first = findings[0]
        idents = sorted({x.cve or x.vuln for x in findings})
        where = ", ".join(sorted({source_label(s) for x in findings for s in x.sources})[:3])
        why = f"in your SBOMs ({where}) with {', '.join(idents[:3])} – {', '.join(first.signals)}"
        out.append(Suggestion(f"sbom:{base}", "sbom", first.name, why, package=first.name, purl=base))
    return out


def dismiss(conn: sqlite3.Connection, key: str, now: datetime) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO suggestions_dismissed (key, at) VALUES (?, ?)", (key, now.isoformat())
    )


# ---------------------------------------------------------------- the weekly report


@dataclass
class Week:
    since: datetime
    found: dict[Level, int]
    done: int
    overdue: list[Overdue]
    failing: list[tuple[str, str]]  # (source id, last success or "never")
    sources: int
    fleet_overdue: int | None
    exposure: tuple[int, int, int, int] | None = None  # names, public IPs, open ports, Shodan CVEs
    releases: list[tuple[str, str, str]] = field(default_factory=list)  # (item, version, kind)
    sbom: SbomSummary | None = None
    fleet_note: str = ""  # " (Wazuh data from 13 Dec)" when the snapshot is old (ADR-057)


def week_of(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> Week:
    since = now - timedelta(days=7)
    found = {Level(r[0]): r[1] for r in conn.execute(
        "SELECT level, count(*) FROM findings WHERE domain = 'security' AND origin = 'live'"
        " AND created_at >= ? GROUP BY level", (since.isoformat(),))}  # fmt: skip
    done = conn.execute("SELECT count(*) FROM findings WHERE acked_at >= ?", (since.isoformat(),)).fetchone()[
        0
    ]
    active = {s.id for s in config.sources.sources if s.active}
    failing = [(r["source_id"], (r["last_ok_at"] or "never")[:10]) for r in conn.execute(
        "SELECT source_id, last_ok_at, last_error_at FROM sources_state WHERE last_error_at IS NOT NULL"
        " AND (last_ok_at IS NULL OR last_error_at > last_ok_at)") if r["source_id"] in active]  # fmt: skip
    fleet_overdue = None
    fleet_note = ""
    if config.rules.fleet is not None:
        from waldo.fleet import fleet_as_of, overdue_fleet, stale_note

        fleet_overdue = len(overdue_fleet(conn, config, now))
        fleet_note = stale_note(fleet_as_of(conn, config), now)
    exposure = None
    if config.rules.exposure is not None:
        import json

        recent = (now - timedelta(days=7)).isoformat()
        names = conn.execute("SELECT count(DISTINCT name) FROM exposure_names WHERE seen_at >= ?",
                             (recent,)).fetchone()[0]  # fmt: skip
        rows = conn.execute(
            "SELECT ports, vulns FROM exposure_ips"
            " WHERE ip IN (SELECT ip FROM exposure_names WHERE seen_at >= ?)",
            (recent,),
        ).fetchall()
        ports = sum(len(json.loads(r[0])) for r in rows)
        vulns = len({v for r in rows for v in json.loads(r[1])})
        exposure = (names, len(rows), ports, vulns)
    overdue = overdue_findings(conn, config, now)
    from waldo.releases import week_releases

    releases = week_releases(conn, since)
    sbom = None
    if config.rules.sbom is not None:
        from waldo.sbom import summary

        sbom = summary(conn, config.rules.sbom, now)
    return Week(since, found, done, overdue, failing, len(active), fleet_overdue, exposure, releases, sbom,
                fleet_note)  # fmt: skip


def _day(d: date) -> str:
    return f"{d.day} {d.strftime('%b')}"


def report_text(week: Week, today: date, *, private: bool = True) -> str:
    """``private``: with the lines about your environment (fleet, exposure, SBOMs, ADR-055)."""
    if not private:
        week = replace(week, fleet_overdue=None, exposure=None, sbom=None)
    e = html.escape
    found = SEP.join(f"{ICON[lvl]} {week.found[lvl]} {lvl.name.lower()}"
                     for lvl in sorted(week.found, reverse=True) if week.found[lvl]) or "none"  # fmt: skip
    lines = [f"<b>📊 Weekly report{SEP}{today.strftime('%a')} {_day(today)}</b>", "",
             f"🆕 <b>Found this week:</b> {found}",
             f"✅ <b>Marked done:</b> {week.done}{SEP}⏰ <b>Overdue:</b> {len(week.overdue)}"]  # fmt: skip
    if week.fleet_overdue is not None:
        lines.append(f"🛡 <b>Overdue on the fleet:</b> {week.fleet_overdue}{e(week.fleet_note)}")
    if week.overdue:
        lines += ["", "<b>⏰ Overdue patches</b>"]
        for o in week.overdue[:TOP]:
            due = f"KEV due {_day(o.deadline)}" if o.kev else f"due {_day(o.deadline)}"
            lines.append(f'{ICON[o.level]} <a href="https://nvd.nist.gov/vuln/detail/{e(o.key)}">{e(o.key)}</a>'
                         f" {e(o.watch_id)} – {o.days} days over{SEP}{due}{SEP}#{o.finding_id}")  # fmt: skip
        if len(week.overdue) > TOP:
            lines.append(f"• +{len(week.overdue) - TOP} more: waldo overdue")
        lines.append(
            "<i>Done / Snooze: the buttons on the original message, or waldo finding done &lt;#&gt;</i>"
        )
    if week.releases:
        listed = ", ".join(
            f"{e(i)} {e(v)}" + (" 🛡" if k == "security" else "") for i, v, k in week.releases[:20]
        )
        more = f" +{len(week.releases) - 20}" if len(week.releases) > 20 else ""
        lines.append(f"📦 <b>Releases:</b> {listed}{more}")
    if week.exposure is not None:
        n, ips, ports, vulns = week.exposure
        lines.append(f"🌍 <b>Internet-facing:</b> {n} names{SEP}{ips} public IPs{SEP}{ports} open ports"
                     f"{SEP}{vulns} CVEs listed by Shodan (waldo exposure)")  # fmt: skip
    if week.sbom is not None and week.sbom.documents:
        s = week.sbom
        stale = f"{SEP}{len(s.stale)} stale" if s.stale else ""
        lines.append(f"🧾 <b>SBOMs:</b> {s.documents} with {s.components} components"
                     f"{SEP}{s.vulnerable} vulnerable"
                     f"{SEP}{s.strong} attacked / KEV / exploited{stale} (waldo sbom)")  # fmt: skip
    lines.append("")
    if week.failing:
        failing = ", ".join(f"{s} (last ok {d})" for s, d in week.failing)
        lines.append(f"🩺 <b>Sources:</b> {week.sources - len(week.failing)} ok{SEP}failing: {e(failing)}")
    else:
        lines.append(f"🩺 <b>Sources:</b> all {week.sources} ok")
    return "\n".join(lines)


def suggestion_parts(tips: list[Suggestion], limit: int = 3900) -> list[str]:
    """Every suggestion, as many messages as it takes (Telegram's limit is 4096)."""
    if not tips:
        return []
    angle = {
        "fleet": "🖥 On your hosts",
        "sbom": "🧾 Inside your applications",
        "vendor": "🧩 Your vendors",
        "kev": "🔥 Exploited this month",
    }
    blocks: list[str] = []
    current = None
    for tip in tips:
        head = f"<b>{angle[tip.angle]}</b>\n" if tip.angle != current else ""
        current = tip.angle
        blocks.append(f"{head}<code>{html.escape(tip.key)}</code>\n"
                      f'<pre><code class="language-yaml">{html.escape(tip.yaml())}</code></pre>')  # fmt: skip
    parts: list[list[str]] = [[]]
    for block in blocks:
        if parts[-1] and len("\n\n".join(parts[-1] + [block])) > limit - 200:
            parts.append([])
        parts[-1].append(block)
    out = []
    for n, part in enumerate(parts, 1):
        count = f" ({n}/{len(parts)})" if len(parts) > 1 else ""
        title = f"<b>💡 Watchlist suggestions{count}</b>"
        if n == 1:
            title += (
                "\n<i>Copy what fits into watchlist.yaml; waldo suggest --dismiss &lt;key&gt; hides one</i>"
            )
        out.append("\n\n".join([title, *part]))
    return out


def to_markdown(text: str) -> str:
    md = re.sub(r'<pre><code class="language-yaml">(.*?)</code></pre>', r"```yaml\n\1\n```", text, flags=re.S)
    md = re.sub(r'<a href="([^"]+)">([^<]+)</a>', r"[\2](\1)", md)
    md = re.sub(r"</?b>", "**", md).replace("<i>", "*").replace("</i>", "*")
    md = re.sub(r"</?code>", "`", md)
    return html.unescape(re.sub(r"<[^>]+>", "", md))


def _send(
    client: httpx.Client, config: ConfigBundle, ref: str, text: str, level: Level | None = None
) -> None:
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
        payload: dict[str, Any] = {
            "text": str(text),
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        if level is not None and level in channel.silent_levels:
            payload["disable_notification"] = True
        send_telegram(client, channel, payload, topic=topic or None)
        return
    md = to_markdown(text)
    title, _, body = md.partition("\n")
    send_discord(client, channel, {"username": channel.username, "allowed_mentions": {"parse": []},
                                   "embeds": [{"title": title.strip("*")[:256], "description": body[:4096],
                                               "color": 0x3E63DD}]})  # fmt: skip


def run_weekly_report(conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle, now: datetime, *,
                      force: bool = False, sleep: Callable[[float], None] = time.sleep) -> bool:  # fmt: skip
    """Send the weekly report when schedule.weekly is due; the first run only starts the schedule."""
    rules = config.rules.weekly_report
    expr = config.rules.schedule.weekly
    if rules is None or (expr is None and not force):
        return False
    tz = ZoneInfo(config.rules.schedule.timezone)
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force:
        if row is None:
            _put_last(conn, now)
            return False
        assert expr is not None
        slot = parse_cron(expr).previous(now.astimezone(tz).replace(tzinfo=None))
        if slot is None or datetime.fromisoformat(row[0]) >= slot.replace(tzinfo=tz):
            return False
    today = now.astimezone(tz).date()
    week = week_of(conn, config, now)
    tips = suggest(conn, config, now) if rules.suggestions else []
    try:
        for ref in rules.channels:
            mine = is_private(config, ref)
            shown = tips if mine else [t for t in tips if t.angle not in ("fleet", "sbom")]
            texts = [report_text(week, today, private=mine), *suggestion_parts(shown)]
            for text in texts:
                _send(client, config, ref, text)
                sleep(1.0)
    except SendError as exc:
        log.warning("weekly report failed", error=str(exc))
        return False
    _put_last(conn, now)
    return True


def _put_last(conn: sqlite3.Connection, now: datetime) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY, now.isoformat()),
    )
