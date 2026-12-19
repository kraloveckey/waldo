"""The dashboard (ADR-048): one self-contained HTML page for management.

What it answers, top to bottom: how much is overdue and is it getting better (stat tiles with the
change over 7 days), what came in and what was done each week, how the overdue count moved, and
the lists behind the numbers – the riskiest CVEs on the fleet, overdue patches, internet-facing
IPs with CVEs, vulnerable components from SBOMs, products near their end of support.

The page is written to the data folder once a day (``dashboard.every``) and right after the
weekly report; ``waldo dashboard --open`` writes it now. It has no external resources: no CDN,
no fonts, no tracking – it opens from disk and can be mailed as one file. File mode 0600, like
the backups: it names hosts and vulnerabilities.

Trend lines need history the database does not keep by itself (yesterday's overdue count), so
each run stores one value per metric and day in ``dashboard_history``. Weekly found / done are
counted from findings and need no history.
"""

from __future__ import annotations

import html
import json
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from waldo.config.loader import ConfigBundle
from waldo.core.models import Level
from waldo.logs import get_logger

log = get_logger(__name__)

LAST_KEY = "dashboard.last"
TOP = 10
METRICS = ("overdue", "fleet_overdue", "fleet_attacked", "fleet_kev", "sbom_strong", "exposure_cves")


@dataclass
class Tile:
    key: str
    label: str
    value: int | None  # None: the feature is off
    note: str
    delta: int | None = None  # against 7 days ago; None without history
    bad_when_up: bool = True


@dataclass
class Board:
    generated: datetime
    tiles: list[Tile]
    weeks: list[tuple[date, int, int]]  # (Monday, found high+, marked done)
    overdue_trend: list[tuple[date, int]]
    fleet: list[dict[str, Any]] = field(default_factory=list)
    overdue: list[dict[str, Any]] = field(default_factory=list)
    exposure: list[dict[str, Any]] = field(default_factory=list)
    sbom: list[dict[str, Any]] = field(default_factory=list)
    eol: list[dict[str, Any]] = field(default_factory=list)
    sources: tuple[int, list[str]] = (0, [])
    fleet_stats: dict[str, int] = field(default_factory=dict)
    fleet_note: str = ""  # " (Wazuh data from 13 Dec)" when the snapshot is old (ADR-057)


# ---------------------------------------------------------------- numbers


def _history(conn: sqlite3.Connection, metric: str, day: date) -> float | None:
    row = conn.execute(
        "SELECT value FROM dashboard_history WHERE metric = ? AND day <= ? ORDER BY day DESC LIMIT 1",
        (metric, day.isoformat()),
    ).fetchone()
    return row[0] if row else None


def record(conn: sqlite3.Connection, day: date, values: dict[str, int | None]) -> None:
    conn.executemany(
        "INSERT INTO dashboard_history (day, metric, value) VALUES (?, ?, ?)"
        " ON CONFLICT(day, metric) DO UPDATE SET value = excluded.value",
        [(day.isoformat(), k, v) for k, v in values.items() if v is not None],
    )


def weekly_counts(
    conn: sqlite3.Connection, tz: ZoneInfo, today: date, weeks: int
) -> list[tuple[date, int, int]]:
    monday = today - timedelta(days=today.weekday())
    out = []
    for n in range(weeks - 1, -1, -1):
        start = monday - timedelta(weeks=n)
        lo = datetime.combine(start, datetime.min.time(), tz).astimezone(UTC).isoformat()
        hi = datetime.combine(start + timedelta(days=7), datetime.min.time(), tz).astimezone(UTC).isoformat()
        found = conn.execute(
            "SELECT count(*) FROM findings WHERE domain = 'security' AND origin = 'live' AND level >= ?"
            " AND created_at >= ? AND created_at < ?",
            (int(Level.HIGH), lo, hi),
        ).fetchone()[0]
        done = conn.execute(
            "SELECT count(*) FROM findings WHERE acked_at >= ? AND acked_at < ?", (lo, hi)
        ).fetchone()[0]
        out.append((start, found, done))
    return out


def build(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> Board:
    from waldo.reports import overdue_findings, week_of

    rules = config.rules.dashboard
    tz = ZoneInfo(config.rules.schedule.timezone)
    today = now.astimezone(tz).date()
    overdue = overdue_findings(conn, config, now)
    values: dict[str, int | None] = dict.fromkeys(METRICS)
    values["overdue"] = len(overdue)
    board = Board(now.astimezone(tz), [], weekly_counts(conn, tz, today, rules.weeks), [])

    for o in overdue[:TOP]:
        board.overdue.append(
            {
                "key": o.key,
                "item": o.watch_id,
                "level": o.level.name.lower(),
                "days": o.days,
                "due": o.deadline.isoformat(),
                "kev": o.kev,
                "id": o.finding_id,
            }
        )

    if config.rules.fleet is not None:
        from waldo.fleet import fleet_as_of, fleet_cves, fleet_stats, overdue_fleet, signal_text, stale_note

        fleet_rules = config.rules.fleet
        items = fleet_cves(conn, fleet_rules)
        late = {o.item.cve: o for o in overdue_fleet(conn, config, now)}
        values["fleet_overdue"] = len(late)
        values["fleet_attacked"] = sum(1 for i in items if "attacked" in i.signals)
        values["fleet_kev"] = sum(1 for i in items if "kev" in i.signals)
        board.fleet_stats = fleet_stats(conn)
        board.fleet_note = stale_note(fleet_as_of(conn, config), now)
        for i in items[:TOP]:
            hosts = (
                ", ".join(i.hosts[:3]) + (f" +{len(i.hosts) - 3}" if len(i.hosts) > 3 else "")
                if rules.show_hosts and fleet_rules.show_hosts
                else ""
            )
            board.fleet.append(
                {
                    "cve": i.cve,
                    "signals": signal_text(i.signals),
                    "attacked": "attacked" in i.signals,
                    "hosts": len(i.hosts),
                    "names": hosts,
                    "packages": ", ".join(i.packages[:2]),
                    "fixed": ", ".join(i.fixed_in[:2]) or ("no fix yet" if i.no_fix else ""),
                    "cvss": i.score,
                    "overdue": late[i.cve].days if i.cve in late else None,
                }
            )

    week = week_of(conn, config, now)
    if week.exposure is not None:
        values["exposure_cves"] = week.exposure[3]
        recent = (now - timedelta(days=7)).isoformat()
        for r in conn.execute(
            "SELECT i.ip, i.ports, i.vulns, group_concat(DISTINCT n.name) AS names FROM exposure_ips i"
            " JOIN exposure_names n ON n.ip = i.ip WHERE n.seen_at >= ? GROUP BY i.ip",
            (recent,),
        ):
            vulns = json.loads(r["vulns"])
            if vulns:
                names = sorted(r["names"].split(","))
                board.exposure.append(
                    {
                        "ip": r["ip"],
                        "names": ", ".join(names[:2]) + (" …" if len(names) > 2 else ""),
                        "ports": ", ".join(map(str, json.loads(r["ports"]))),
                        "cves": len(vulns),
                    }
                )
        board.exposure.sort(key=lambda e: -e["cves"])
        board.exposure = board.exposure[:TOP]

    if config.rules.sbom is not None:
        from waldo.sbom import sbom_findings, source_label

        findings = sbom_findings(conn, now)
        values["sbom_strong"] = len({f.purl for f in findings if f.strong})
        seen = set()
        for f in findings:
            if f.purl in seen:
                continue
            seen.add(f.purl)
            board.sbom.append(
                {
                    "component": f"{f.name} {f.version}",
                    "id": f.cve or f.vuln,
                    "severity": f.severity,
                    "signals": ", ".join(f.signals),
                    "fixed": f.fixed,
                    "where": ", ".join(source_label(s) for s in f.sources[:2]),
                }
            )
            if len(board.sbom) >= TOP:
                break

    for r in conn.execute(
        "SELECT watch_id, cycle, min(threshold) AS t FROM eol_warnings GROUP BY watch_id, cycle"
        " ORDER BY t, watch_id"
    ):
        when = "ended" if r["t"] == 0 else f"within {r['t']} days"
        board.eol.append({"item": r["watch_id"], "cycle": r["cycle"], "when": when, "ended": r["t"] == 0})

    board.sources = (week.sources - len(week.failing), [s for s, _ in week.failing])

    record(conn, today, values)
    before = today - timedelta(days=7)

    def delta(metric: str) -> int | None:
        now_v, old = values.get(metric), _history(conn, metric, before)
        return None if now_v is None or old is None else int(now_v - old)

    fleet_on = config.rules.fleet is not None
    board.tiles = [
        Tile(
            "overdue",
            "Overdue patches",
            values["overdue"],
            "watchlist findings past their deadline",
            delta("overdue"),
        ),
        Tile(
            "fleet_overdue",
            "Overdue on the fleet",
            values["fleet_overdue"],
            "exploited CVEs still on hosts past the deadline",
            delta("fleet_overdue"),
        ),
        Tile(
            "fleet_attacked",
            "Attacked now, on our hosts",
            values["fleet_attacked"],
            "CVEs honeypots see exploited this week",
            delta("fleet_attacked"),
        ),
        Tile(
            "fleet_kev",
            "CISA KEV on our hosts",
            values["fleet_kev"],
            "known exploited, present",
            delta("fleet_kev"),
        ),
        Tile(
            "exposure_cves",
            "CVEs on public IPs",
            values["exposure_cves"],
            "listed by Shodan for our names",
            delta("exposure_cves"),
        ),
        Tile(
            "sbom_strong",
            "Exploited inside our apps",
            values["sbom_strong"],
            "SBOM components with an exploited vulnerability",
            delta("sbom_strong"),
        ),
    ]
    if not fleet_on:
        board.tiles = [t for t in board.tiles if not t.key.startswith("fleet")]
    board.tiles = [t for t in board.tiles if t.value is not None]

    days = conn.execute(
        "SELECT day, value FROM dashboard_history WHERE metric = 'overdue' AND day >= ? ORDER BY day",
        ((today - timedelta(weeks=rules.weeks)).isoformat(),),
    ).fetchall()
    board.overdue_trend = [(date.fromisoformat(d), int(v)) for d, v in days]
    return board


# ---------------------------------------------------------------- the page

CSS = """
.viz-root{color-scheme:light;--page:#f9f9f9;--surface-1:#ffffff;--text-primary:#191919;--text-secondary:#666666;
--grid:#e7e7e7;--axis:#c2c2c2;--border:rgba(11,11,11,.10);--series-1:#257de0;--series-2:#f47230;
--good:#0aac23;--good-text:#006c10;--critical:#dc3c3d;--serious:#f18a59;--wash:rgba(11,11,11,.04)}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;
--page:#0b0b0b;--surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#303030;--axis:#474747;
--border:rgba(255,255,255,.10);--series-1:#338ced;--series-2:#e76624;--good-text:#53c556;
--wash:rgba(255,255,255,.05)}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--text-primary);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
.viz-root{background:var(--page);color:var(--text-primary);min-height:100vh}
main{max-width:1160px;margin:0 auto;padding:32px 24px 48px}
header{display:flex;justify-content:space-between;align-items:baseline;gap:16px;flex-wrap:wrap;margin-bottom:24px}
h1{font-size:22px;margin:0;font-weight:650}
h2{font-size:15px;margin:0 0 2px;font-weight:650}
.sub{color:var(--text-secondary);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--surface-1);border:1px solid var(--border);border-radius:10px;padding:16px 18px}
.tile .label{color:var(--text-secondary);font-size:13px}
.tile .value{font-size:34px;font-weight:650;line-height:1.15;margin:6px 0 2px}
.tile .note{color:var(--text-secondary);font-size:12px}
.delta{font-size:12px;font-weight:600}
.delta.better{color:var(--good-text)}.delta.worse{color:var(--critical)}.delta.same{color:var(--text-secondary)}
.state{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;margin-top:6px}
.state i{width:8px;height:8px;border-radius:50%;display:inline-block}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:16px;margin-bottom:16px}
.legend{display:flex;gap:16px;font-size:12px;color:var(--text-secondary);margin:8px 0 4px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:10px;height:10px;border-radius:2px;display:inline-block}
svg text{fill:var(--text-secondary);font-size:11px;font-variant-numeric:tabular-nums}
.chart{position:relative}
.tip{position:absolute;pointer-events:none;background:var(--surface-1);color:var(--text-primary);
border:1px solid var(--border);border-radius:8px;padding:6px 9px;font-size:12px;
box-shadow:0 4px 14px rgba(0,0,0,.12);white-space:nowrap;display:none;z-index:2}
.hit{fill:transparent;cursor:default}.hit:hover{fill:var(--wash)}
details{margin-top:6px}summary{color:var(--text-secondary);font-size:12px;cursor:pointer}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--text-secondary);font-weight:500;font-size:12px;padding:6px 8px;
border-bottom:1px solid var(--axis)}
td{padding:7px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tr:last-child td{border-bottom:none}
.section{margin-bottom:16px}
.empty{color:var(--text-secondary);font-size:13px;padding:8px 0}
.pill{display:inline-block;font-size:11px;font-weight:600;padding:1px 7px;border-radius:999px;
border:1px solid var(--border);white-space:nowrap}
.pill.crit{color:var(--critical);border-color:var(--critical)}
a{color:var(--series-1);text-decoration:none}a:hover{text-decoration:underline}
footer{color:var(--text-secondary);font-size:12px;margin-top:24px}
"""

SCRIPT = """
document.querySelectorAll('.chart').forEach(function (box) {
  var tip = box.querySelector('.tip');
  box.querySelectorAll('[data-tip]').forEach(function (el) {
    el.addEventListener('mousemove', function (ev) {
      var r = box.getBoundingClientRect();
      tip.innerHTML = el.getAttribute('data-tip');
      tip.style.display = 'block';
      var x = ev.clientX - r.left + 12, w = tip.offsetWidth;
      if (x + w > r.width) x = ev.clientX - r.left - w - 12;
      tip.style.left = x + 'px';
      tip.style.top = (ev.clientY - r.top - 10) + 'px';
    });
    el.addEventListener('mouseleave', function () { tip.style.display = 'none'; });
  });
});
"""

e = html.escape


def _day(d: date) -> str:
    return f"{d.day} {d.strftime('%b')}"


def _nice_max(value: int) -> int:
    """The top of the axis: two equal round steps (0, step, 2·step) that hold the value."""
    for step in (2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000, 10000):
        if value <= step * 2:
            return step * 2
    return -(-value // 10000) * 10000


def _bar(x: float, y: float, w: float, h: float, color: str) -> str:
    """A bar anchored to the baseline with 4px rounded data-end (top) corners."""
    if h <= 0:
        return ""
    r = min(4.0, w / 2, h)
    path = (
        f"M{x:.1f},{y + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} H{x + w - r:.1f}"
        f" Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z"
    )
    return f'<path d="{path}" fill="var({color})"/>'


def weeks_chart(weeks: list[tuple[date, int, int]]) -> str:
    width, height, left, right, top, bottom = 560, 220, 34, 8, 10, 26
    plot_w, plot_h = width - left - right, height - top - bottom
    top_value = _nice_max(max([max(f, d) for _, f, d in weeks] + [1]))
    group = plot_w / len(weeks)
    bar_w = max(3.0, min(16.0, (group - 10) / 2))
    parts = []
    for tick in (0, top_value // 2, top_value):
        y = top + plot_h - plot_h * tick / top_value
        color = "var(--axis)" if tick == 0 else "var(--grid)"
        parts.append(f'<line x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}" stroke="{color}"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{tick}</text>')
    every = 1 if len(weeks) <= 8 else 2
    for n, (monday, found, done) in enumerate(weeks):
        cx = left + group * n + group / 2
        x1 = cx - bar_w - 1  # a 2px surface gap between the two bars
        for x, value, color in ((x1, found, "--series-1"), (cx + 1, done, "--series-2")):
            h = plot_h * value / top_value
            parts.append(_bar(x, top + plot_h - h, bar_w, h, color))
        if (len(weeks) - 1 - n) % every == 0:
            parts.append(f'<text x="{cx:.1f}" y="{height - 8}" text-anchor="middle">{_day(monday)}</text>')
        tip = f"<b>Week of {_day(monday)}</b><br>Found, high and above: {found}<br>Marked done: {done}"
        parts.append(
            f'<rect class="hit" x="{left + group * n:.1f}" y="{top}" width="{group:.1f}"'
            f' height="{plot_h}" data-tip="{e(tip)}"/>'
        )
    rows = "".join(
        f"<tr><td>{_day(m)}</td><td class=num>{f}</td><td class=num>{d}</td></tr>" for m, f, d in weeks
    )
    return (
        '<div class="legend"><span><i style="background:var(--series-1)"></i>Found, high and above</span>'
        '<span><i style="background:var(--series-2)"></i>Marked done</span></div>'
        f'<div class="chart"><svg viewBox="0 0 {width} {height}" width="100%" role="img"'
        f' aria-label="Findings found and marked done per week">{"".join(parts)}</svg>'
        '<div class="tip"></div></div>'
        "<details><summary>Table</summary><table><tr><th>Week of</th><th class=num>Found</th>"
        f"<th class=num>Done</th></tr>{rows}</table></details>"
    )


def trend_chart(points: list[tuple[date, int]]) -> str:
    if len(points) < 2:
        since = _day(points[0][0]) if points else "today"
        return f'<p class="empty">The line builds up day by day from {since}: one point a day.</p>'
    width, height, left, right, top, bottom = 560, 220, 34, 12, 10, 26
    plot_w, plot_h = width - left - right, height - top - bottom
    top_value = _nice_max(max(v for _, v in points))
    first, last = points[0][0], points[-1][0]
    span = max((last - first).days, 1)

    def xy(d: date, v: int) -> tuple[float, float]:
        return left + plot_w * (d - first).days / span, top + plot_h - plot_h * v / top_value

    parts = []
    for tick in (0, top_value // 2, top_value):
        y = top + plot_h - plot_h * tick / top_value
        color = "var(--axis)" if tick == 0 else "var(--grid)"
        parts.append(f'<line x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}" stroke="{color}"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{tick}</text>')
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in (xy(d, v) for d, v in points))
    parts.append(
        f'<polyline points="{line}" fill="none" stroke="var(--series-1)" stroke-width="2"'
        ' stroke-linejoin="round" stroke-linecap="round"/>'
    )
    for label_day in (first, last):
        x, _ = xy(label_day, 0)
        anchor = "start" if label_day == first else "end"
        parts.append(f'<text x="{x:.1f}" y="{height - 8}" text-anchor="{anchor}">{_day(label_day)}</text>')
    x, y = xy(*points[-1])
    parts.append(
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="var(--series-1)" stroke="var(--surface-1)"'
        ' stroke-width="2"/>'
    )
    step = plot_w / len(points)
    for d, v in points:
        px, _ = xy(d, v)
        parts.append(
            f'<rect class="hit" x="{px - step / 2:.1f}" y="{top}" width="{step:.1f}" height="{plot_h}"'
            f' data-tip="{e(f"<b>{_day(d)}</b><br>Overdue: {v}")}"/>'
        )
    rows = "".join(f"<tr><td>{_day(d)}</td><td class=num>{v}</td></tr>" for d, v in points[-14:])
    return (
        f'<div class="chart"><svg viewBox="0 0 {width} {height}" width="100%" role="img"'
        f' aria-label="Overdue patches per day">{"".join(parts)}</svg><div class="tip"></div></div>'
        "<details><summary>Table (last 14 days)</summary>"
        "<table><tr><th>Day</th><th class=num>Overdue</th></tr>"
        f"{rows}</table></details>"
    )


def tile_html(t: Tile) -> str:
    value = t.value or 0
    if t.delta is None:
        delta = '<span class="delta same">no week-ago value yet</span>'
    elif t.delta == 0:
        delta = '<span class="delta same">same as a week ago</span>'
    else:
        worse = (t.delta > 0) == t.bad_when_up
        arrow = "▲" if t.delta > 0 else "▼"
        delta = (
            f'<span class="delta {"worse" if worse else "better"}">{arrow} {abs(t.delta)}'
            f" vs a week ago</span>"
        )
    state = (
        '<span class="state" style="color:var(--critical)"><i style="background:var(--critical)"></i>'
        "Needs action</span>"
        if value
        else '<span class="state" style="color:var(--good-text)"><i style="background:var(--good)"></i>'
        "Clear</span>"
    )
    return (
        f'<div class="card tile"><div class="label">{e(t.label)}</div><div class="value">{value}</div>'
        f"{delta}<div>{state}</div><div class=note>{e(t.note)}</div></div>"
    )


def _table(head: list[tuple[str, bool]], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f'<p class="empty">{e(empty)}</p>'
    th = "".join(f"<th{' class=num' if num else ''}>{e(h)}</th>" for h, num in head)
    body = "".join(
        "<tr>"
        + "".join(f"<td{' class=num' if head[i][1] else ''}>{c}</td>" for i, c in enumerate(r))
        + "</tr>"
        for r in rows
    )
    return f"<table><tr>{th}</tr>{body}</table>"


def _cve(key: str) -> str:
    if key.startswith("CVE-"):
        return f'<a href="https://nvd.nist.gov/vuln/detail/{e(key)}">{e(key)}</a>'
    return f'<a href="https://osv.dev/vulnerability/{e(key)}">{e(key)}</a>'


def render(board: Board) -> str:
    stamp = f"{_day(board.generated.date())} {board.generated.year}, {board.generated.strftime('%H:%M %Z')}"
    sections = []
    if board.fleet or board.fleet_stats:
        rows = [
            [
                _cve(f["cve"]) + (' <span class="pill crit">🎯 attacked</span>' if f["attacked"] else ""),
                e(f["signals"]),
                str(f["hosts"]) + (f"<div class=sub>{e(f['names'])}</div>" if f["names"] else ""),
                e(f["packages"]),
                e(f["fixed"] or "–"),
                f'<span class="pill crit">{f["overdue"]} days</span>' if f["overdue"] else "–",
            ]
            for f in board.fleet
        ]
        sections.append(
            (
                "Top risks on our hosts",
                "CVEs with exploitation signals, the most dangerous first (Wazuh)" + board.fleet_note,
                _table(
                    [
                        ("CVE", False),
                        ("Why", False),
                        ("Hosts", True),
                        ("Package", False),
                        ("Fixed in", False),
                        ("Overdue", True),
                    ],
                    rows,
                    "No CVE with an exploitation signal on the fleet.",
                ),
            )
        )
    rows = [
        [
            _cve(o["key"]),
            e(o["item"]),
            e(o["level"]),
            f"{o['days']}",
            e(o["due"]) + (" (KEV)" if o["kev"] else ""),
            f"#{o['id']}",
        ]
        for o in board.overdue
    ]
    sections.append(
        (
            "Overdue patches",
            "Watchlist findings past their deadline (SLA or CISA KEV due date)",
            _table(
                [
                    ("CVE", False),
                    ("Product", False),
                    ("Level", False),
                    ("Days over", True),
                    ("Due", False),
                    ("Finding", False),
                ],
                rows,
                "Nothing is overdue.",
            ),
        )
    )
    if board.exposure:
        rows = [[e(x["ip"]), e(x["names"]), e(x["ports"]), str(x["cves"])] for x in board.exposure]
        sections.append(
            (
                "Internet-facing",
                "Public IPs of our names with CVEs listed by Shodan – leads to check",
                _table([("IP", False), ("Names", False), ("Open ports", False), ("CVEs", True)], rows, ""),
            )
        )
    if board.sbom:
        rows = [
            [
                e(s["component"]),
                _cve(s["id"]),
                e((s["severity"] or "–").lower()),
                e(s["signals"] or "–"),
                e(s["fixed"] or "no fix yet"),
                e(s["where"]),
            ]
            for s in board.sbom
        ]
        sections.append(
            (
                "Inside our applications",
                "SBOM components with known vulnerabilities (OSV)",
                _table(
                    [
                        ("Component", False),
                        ("Advisory", False),
                        ("Severity", False),
                        ("Signals", False),
                        ("Fixed in", False),
                        ("Where", False),
                    ],
                    rows,
                    "",
                ),
            )
        )
    if board.eol:
        rows = [
            [
                e(x["item"]),
                e(x["cycle"]),
                f'<span class="pill crit">{e(x["when"])}</span>' if x["ended"] else e(x["when"]),
            ]
            for x in board.eol
        ]
        sections.append(
            (
                "End of support",
                "Release lines we run that reach or passed their end of support",
                _table([("Product", False), ("Line", False), ("Support", False)], rows, ""),
            )
        )
    ok, failing = board.sources
    health = (
        f"All {ok} sources answered this week."
        if not failing
        else f"{ok} sources answered; failing: {', '.join(failing)}."
    )
    stats = board.fleet_stats
    fleet_note = (
        f" Fleet: {stats.get('agents', 0)} agents, {stats.get('detections', 0):,} detections in Wazuh."
        if stats
        else ""
    )
    body = [
        f"<header><div><h1>Security status</h1><div class=sub>Waldo · {e(stamp)}</div></div>"
        f"<div class=sub>{e(health)}</div></header>",
        '<section class="kpis">' + "".join(tile_html(t) for t in board.tiles) + "</section>",
        '<section class="grid2">',
        '<div class="card"><h2>Each week</h2>'
        "<div class=sub>New findings (high and above) and findings marked done</div>"
        + weeks_chart(board.weeks)
        + "</div>",
        '<div class="card"><h2>Overdue patches over time</h2>'
        "<div class=sub>Watchlist findings past their deadline,"
        " one point a day</div>" + trend_chart(board.overdue_trend) + "</div>",
        "</section>",
    ]
    for title, sub, table in sections:
        body.append(
            f'<section class="card section"><h2>{e(title)}</h2><div class=sub>{e(sub)}</div>{table}</section>'
        )
    body.append(
        f"<footer>Generated by Waldo.{e(fleet_note)} Numbers are as of the time above;"
        " the page does not update itself.</footer>"
    )
    return (
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width,initial-scale=1">'
        "<title>Security status · Waldo</title>"
        f"<style>{CSS}</style></head><body><div class=viz-root><main>{''.join(body)}</main></div>"
        f"<script>{SCRIPT}</script></body></html>"
    )


# ---------------------------------------------------------------- writing it


def target(config: ConfigBundle, data_dir: Path) -> Path:
    path = config.rules.dashboard.path
    return Path(path).expanduser() if path else data_dir / "dashboard.html"


def write_dashboard(conn: sqlite3.Connection, config: ConfigBundle, data_dir: Path, now: datetime) -> Path:
    page = render(build(conn, config, now))
    path = target(config, data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(page)
    tmp.chmod(0o600)
    tmp.replace(path)
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY, now.isoformat()),
    )
    log.info("dashboard written", path=str(path))
    return path


def run_dashboard(
    conn: sqlite3.Connection, config: ConfigBundle, data_dir: Path, now: datetime, *, force: bool = False
) -> Path | None:
    rules = config.rules.dashboard
    if not rules.enabled:
        return None
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last and now - datetime.fromisoformat(last[0]) < rules.every:
        return None
    try:
        return write_dashboard(conn, config, data_dir, now)
    except OSError as exc:
        log.warning("dashboard not written", error=type(exc).__name__)
        return None


def send_dashboard(client: Any, config: ConfigBundle, path: Path) -> int:
    """The page as a file to ``dashboard.channels`` (with the weekly report); returns files sent."""
    from waldo.config.schema import DiscordChannel, EmailChannel, TelegramChannel
    from waldo.notify.channels import (
        SendError,
        not_configured,
        send_discord_file,
        send_email,
        send_telegram_file,
    )

    sent = 0
    content = path.read_bytes()
    caption = "📊 <b>Security status</b> – the weekly page, open it in a browser"
    for ref in config.rules.dashboard.channels:
        channel_id, _, topic = ref.partition(":")
        channel = config.channels.get(channel_id)
        try:
            if isinstance(channel, TelegramChannel) and not not_configured(channel):
                send_telegram_file(client, channel, path.name, content, caption, topic=topic or None)
            elif isinstance(channel, DiscordChannel) and not not_configured(channel):
                send_discord_file(
                    client, channel, path.name, content, "📊 **Security status** – the weekly page"
                )
            elif isinstance(channel, EmailChannel) and not not_configured(channel):
                send_email(channel, {"text": caption}, [(path.name, content, "text/html")])
            else:
                log.warning("dashboard channel cannot take files", channel=ref)
                continue
            sent += 1
        except SendError as exc:
            log.warning("dashboard not sent", channel=ref, error=str(exc))
    return sent
