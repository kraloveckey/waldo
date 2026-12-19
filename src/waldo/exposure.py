"""What of yours is reachable from the internet (ADR-044) – passive only, nothing is scanned.

Once a day, for the domains in ``rules.exposure.domains``:

1. names from Certificate Transparency (crt.sh, CertSpotter as a fallback): every host name that got
   a certificate, wildcards dropped, ``include`` / ``exclude`` applied;
2. their public IPs from DNS (private and CDN-only answers are kept apart);
3. what Shodan already knows about each IP from its free InternetDB: open ports, product CPEs,
   CVEs, tags – Shodan's earlier scans, Waldo sends no packet to the hosts.

What it is used for:

* a watch item whose product is seen on one of your public IPs counts as ``exposure: internet``
  in the rules (``exposure == 'internet'`` raises the level) – no more guessing in the watchlist;
* alerts to ``rules.exposure.channels`` when a new port opens or Shodan lists a new CVE on your IP;
  the first run is history, as everywhere;
* the weekly report counts it; ``waldo exposure`` lists it.

Who learns what: crt.sh / CertSpotter see the domain names asked about, Shodan the IPs, your DNS
resolver the host names. All of it is public already; nothing is posted anywhere.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import sqlite3
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import ExposureRules
from waldo.logs import get_logger

log = get_logger(__name__)

LAST_KEY = "exposure.last"
SEEDED_KEY = "exposure.seeded"
CRTSH = "https://crt.sh/"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
INTERNETDB = "https://internetdb.shodan.io/"
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
MAX_NAMES = 5000
RECENT = timedelta(days=7)  # a name seen this recently is current
KEEP = timedelta(days=90)  # forgotten after this


# ---------------------------------------------------------------- discovery


class CrtShError(RuntimeError):
    pass


def names_from_crtsh(
    client: httpx.Client, domain: str, sleep: Callable[[float], None] = time.sleep
) -> set[str]:
    """crt.sh is often overloaded (502/503): three tries, then the caller falls back."""
    status = "?"
    for attempt in range(3):
        if attempt:
            sleep(10.0 * attempt)
        try:
            r = client.get(CRTSH, params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
                           timeout=httpx.Timeout(120.0, connect=15.0))  # fmt: skip
        except httpx.HTTPError as exc:
            status = type(exc).__name__
            continue
        if r.status_code == 200:
            break
        status = f"HTTP {r.status_code}"
    else:
        raise CrtShError(f"crt.sh {status} after 3 tries")
    out: set[str] = set()
    for row in r.json():
        for name in str(row.get("name_value", "")).splitlines():
            out.add(name.strip().lower())
    return out


def names_from_certspotter(client: httpx.Client, domain: str) -> set[str]:
    out: set[str] = set()
    after = None
    for _ in range(20):  # pages of 100 issuances
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        r = client.get(CERTSPOTTER, params=params, timeout=60.0)
        if r.status_code != 200:
            break
        page = r.json()
        if not page:
            break
        for issuance in page:
            out |= {n.lower() for n in issuance.get("dns_names", [])}
        after = page[-1].get("id")
    return out


def discover(client: httpx.Client, rules: ExposureRules,
             sleep: Callable[[float], None] = time.sleep) -> tuple[set[str], list[str]]:  # fmt: skip
    """(host names, notes)."""
    names: set[str] = set()
    notes = []
    for domain in rules.domains:
        # both logs: each misses names the other has (crt.sh dropped 43 of 77 on 11 Dec)
        try:
            crt = names_from_crtsh(client, domain, sleep)
            crt_note = f"{len(crt)} from crt.sh"
        except (CrtShError, ValueError) as exc:
            crt, crt_note = set(), str(exc)
        try:
            spotter = names_from_certspotter(client, domain)
        except (httpx.HTTPError, ValueError):
            spotter = set()
        found = crt | spotter
        notes.append(f"{domain}: {len(found)} names ({crt_note}, {len(spotter)} from CertSpotter)")
        names |= {n for n in found if n == domain or n.endswith("." + domain)}
    names = {n for n in names if not n.startswith("*.") and NAME_RE.match(n)}
    if rules.include:
        names = {n for n in names if any(re.search(p, n) for p in rules.include)}
    names = {n for n in names if not any(re.search(p, n) for p in rules.exclude)}
    return set(sorted(names)[:MAX_NAMES]), notes


def resolve(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({str(i[4][0]) for i in infos})


def public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_global


def internetdb(client: httpx.Client, ip: str) -> dict[str, Any] | None:
    r = client.get(INTERNETDB + ip, timeout=20.0)
    if r.status_code == 404:
        return {"ports": [], "cpes": [], "vulns": [], "tags": [], "hostnames": []}
    if r.status_code != 200:
        return None
    data: dict[str, Any] = r.json()
    return data


# ---------------------------------------------------------------- storing and comparing


@dataclass
class ExposureReport:
    names: int = 0
    ips: int = 0
    notes: list[str] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)  # message texts
    items: set[str] = field(default_factory=set)


def item_exposure(
    conn: sqlite3.Connection, config: ConfigBundle, now: datetime | None = None
) -> dict[str, list[str]]:
    """watch item → "host:port" where its product shows on a public IP (InternetDB CPEs)."""
    from waldo.match import CompiledItem

    items = [(i, CompiledItem(i)) for i in config.watchlist.items if i.active]
    out: dict[str, list[str]] = {}
    recent = ((now or datetime.now(UTC)) - RECENT).isoformat()  # the run's clock, not the wall's
    rows = conn.execute(
        "SELECT ip, ports, cpes, tags FROM exposure_ips"
        " WHERE ip IN (SELECT ip FROM exposure_names WHERE seen_at >= ?)",
        (recent,),
    )
    for row in rows:
        if "cdn" in json.loads(row["tags"] or "[]"):
            continue  # a CDN front shows the CDN's software, not yours
        # applications only: an OS (cpe:/o:linux:linux_kernel) is not a service you expose
        cpes = [c for c in json.loads(row["cpes"] or "[]") if c.startswith(("cpe:/a:", "cpe:2.3:a:"))]
        names = [
            r[0] for r in conn.execute("SELECT name FROM exposure_names WHERE ip = ? LIMIT 1", (row["ip"],))
        ]
        where = f"{names[0] if names else row['ip']}"
        for cpe in cpes:
            parts = cpe.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
            if len(parts) < 3:
                continue
            pair = f"{parts[1]}:{parts[2]}".lower()
            for item, ci in items:
                if pair in ci.cpes or ci.text_hit(f"{parts[1]} {parts[2]}".replace("_", " ")):
                    out.setdefault(item.id, []).append(where)
    return {k: sorted(set(v)) for k, v in out.items()}


def run_exposure(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    *,
    force: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> ExposureReport | None:
    rules = config.rules.exposure
    if rules is None or not rules.domains:
        return None
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last and now - datetime.fromisoformat(last[0]) < rules.every:
        return None
    report = ExposureReport()
    try:
        names, report.notes = discover(client, rules, sleep)
    except httpx.HTTPError as exc:
        log.warning("exposure discovery failed", error=type(exc).__name__)
        return None
    with ThreadPoolExecutor(max_workers=16) as pool:
        ordered = sorted(names)  # the same order on both sides of the zip
        resolved = dict(zip(ordered, pool.map(resolve, ordered), strict=True))
    stamp = now.isoformat()
    # names and IPs are kept: a log that misses a name one day must not make its IP "new" the next
    conn.executemany("INSERT OR REPLACE INTO exposure_names (name, ip, seen_at) VALUES (?, ?, ?)",
                     [(n, ip, stamp) for n, ips in resolved.items() for ip in ips])  # fmt: skip
    ips = sorted({ip for v in resolved.values() for ip in v if public(ip)})
    report.names, report.ips = len(names), len(ips)
    seeded = conn.execute("SELECT 1 FROM meta WHERE key = ?", (SEEDED_KEY,)).fetchone() is not None
    for ip in ips:
        data = internetdb(client, ip)
        sleep(0.3)
        if data is None:
            continue
        before = conn.execute("SELECT ports, vulns FROM exposure_ips WHERE ip = ?", (ip,)).fetchone()
        ports, vulns = sorted(data.get("ports", [])), sorted(data.get("vulns", []))
        conn.execute(
            "INSERT INTO exposure_ips (ip, ports, cpes, vulns, tags, checked_at) VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(ip) DO UPDATE SET ports = excluded.ports, cpes = excluded.cpes,"
            " vulns = excluded.vulns, tags = excluded.tags, checked_at = excluded.checked_at",
            (ip, json.dumps(ports), json.dumps(data.get("cpes", [])), json.dumps(vulns),
             json.dumps(data.get("tags", [])), stamp),
        )  # fmt: skip
        if seeded and "cdn" not in data.get("tags", []):
            old_ports = set(json.loads(before["ports"])) if before else set()
            old_vulns = set(json.loads(before["vulns"])) if before else set()
            host = next((n for n, v in resolved.items() if ip in v), ip)
            if new_ports := sorted(set(ports) - old_ports):
                listed = ", ".join(map(str, new_ports))
                report.alerts.append(f"🌍 <b>New open port on {host}</b>\n{ip}: {listed} (seen by Shodan)")
            if new_vulns := sorted(set(vulns) - old_vulns):
                links = ", ".join(
                    f'<a href="https://nvd.nist.gov/vuln/detail/{v}">{v}</a>' for v in new_vulns[:10]
                )
                report.alerts.append(f"🌍 <b>Shodan lists new CVEs on {host}</b>\n{ip}: {links}")
    conn.execute("DELETE FROM exposure_names WHERE seen_at < ?", ((now - KEEP).isoformat(),))
    for key in (LAST_KEY, SEEDED_KEY):
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, stamp),
        )
    exposed = item_exposure(conn, config, now)
    old = {r[0] for r in conn.execute("SELECT watch_id FROM exposure_items")}
    conn.execute("DELETE FROM exposure_items")
    conn.executemany("INSERT INTO exposure_items (watch_id, places) VALUES (?, ?)",
                     [(w, json.dumps(p)) for w, p in exposed.items()])  # fmt: skip
    report.items = set(exposed)
    if changed := old ^ set(exposed):  # rescored: internet-facing raises levels
        from waldo.epss import queue_rescore

        marks = ",".join("?" * len(changed))
        keys = [r[0] for r in conn.execute(
            f"SELECT DISTINCT threat_key FROM matches WHERE watch_id IN ({marks})", sorted(changed))]  # noqa: S608  # fmt: skip
        queue_rescore(conn, keys)
    _send_alerts(client, config, rules, report.alerts, sleep)
    log.info("exposure checked", names=report.names, ips=report.ips, alerts=len(report.alerts),
             internet_items=len(report.items))  # fmt: skip
    return report


def _send_alerts(client: httpx.Client, config: ConfigBundle, rules: ExposureRules, alerts: list[str],
                 sleep: Callable[[float], None]) -> None:  # fmt: skip
    from waldo.notify.channels import SendError
    from waldo.reports import _send

    for text in alerts[:20]:
        for ref in rules.channels:
            try:
                _send(client, config, ref, text)
            except SendError as exc:
                log.warning("exposure alert failed", channel=ref, error=str(exc))
            sleep(1.0)
