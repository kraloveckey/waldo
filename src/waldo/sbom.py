"""Software bills of materials (ADR-047).

Wazuh sees OS packages. What it does not see is what sits inside an application: the jars of a
Keycloak in /opt, the node modules of an n8n image, the Python wheels of a tool in a venv. An SBOM
lists exactly that, and syft makes one for a folder, a host or a container image in seconds.

Where SBOMs come from (CycloneDX JSON, any of them, all optional):

* ``sbom.dir`` – every ``*.json`` in a folder (default ``<config dir>/sbom``): a cron job on a
  server writes ``syft dir:/opt/keycloak -o cyclonedx-json`` there, or you drop a file in;
* ``sbom.ssh`` – a file a server writes itself (a syft cron job), read with ``ssh host cat -- path``
  and your own SSH keys; nothing else runs on the server (docs/sbom.md has the cron job);
* ``sbom.urls`` – an SBOM a server or CI publishes over HTTPS (Bearer token from .env if needed);
* ``sbom.images`` – container images that Waldo scans itself with syft, when syft is installed.

Every ``sbom.every`` (6 h) the sources are read again; an unchanged document (same sha256) is
skipped. Then:

1. components are mapped to watch items (purl base in ``match.purl``, the item's name or id, or
   ``match.packages``) and become installed versions for the version verdict (ADR-039);
2. versioned purls are sent to OSV (``api.osv.dev``, batch query: package names and versions,
   nothing else) at most once a day each; advisory details are kept and refreshed weekly;
3. a component whose advisory is in CISA KEV, attacked now (ADR-046) or exploited is an instant
   alert to ``sbom.channels``, once per component and advisory; the rest is in the weekly report,
   the dashboard and ``waldo sbom``. The first run is history.

Untrusted input: an SBOM is data. Size is capped, only JSON is parsed, nothing in it is run.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import SbomRules, SbomSsh, SbomUrl, WatchItem
from waldo.logs import get_logger
from waldo.match import purl_base

log = get_logger(__name__)

LAST_KEY = "sbom.last"
SEEDED_KEY = "sbom.seeded"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
MAX_BYTES = 100 * 1024 * 1024
BATCH = 1000  # OSV's limit per batch query
OSV_EVERY = timedelta(hours=24)
DETAILS_EVERY = timedelta(days=7)
MAX_DETAILS = 400  # advisory lookups per run; the rest on the next one
SYFT_TIMEOUT = 900
STRONG = ("attacked", "kev", "exploited")


class SbomError(Exception):
    """Reading one SBOM failed; the message is safe to log (no tokens, no URLs with secrets)."""


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    purl: str  # with the version; "" when unknown
    type: str


@dataclass
class Document:
    subject: str | None
    generated_at: str | None
    components: list[Component]


# ---------------------------------------------------------------- reading CycloneDX


def _walk(nodes: Any) -> Iterator[dict[str, Any]]:
    for node in nodes if isinstance(nodes, list) else []:
        if isinstance(node, dict):
            yield node
            yield from _walk(node.get("components"))


def versioned_purl(purl: str, version: str) -> str:
    """syft writes the version into the purl; other tools may not."""
    if not purl:
        return ""
    head = purl.split("#", 1)[0].split("?", 1)[0]
    if "@" in head.rsplit("/", 1)[-1] or not version:
        return purl
    rest = purl[len(head) :]
    return f"{head}@{version}{rest}"


def parse(raw: bytes) -> Document:
    """A CycloneDX JSON document (any spec version) → its components, deduplicated."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise SbomError(f"not JSON: {type(exc).__name__}") from None
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise SbomError("not a CycloneDX document (bomFormat)")
    meta: dict[str, Any] = data["metadata"] if isinstance(data.get("metadata"), dict) else {}
    subject_node: dict[str, Any] = meta["component"] if isinstance(meta.get("component"), dict) else {}
    subject = " ".join(str(subject_node[k]) for k in ("name", "version") if subject_node.get(k)) or None
    seen: dict[tuple[str, str, str], Component] = {}
    for node in _walk(data.get("components")):
        name, version = str(node.get("name") or "").strip(), str(node.get("version") or "").strip()
        kind = str(node.get("type") or "")
        if not name or not version or kind in ("file", "operating-system"):
            continue
        purl = versioned_purl(str(node.get("purl") or "").strip(), version)
        seen.setdefault((name, version, purl), Component(name, version, purl, kind))
    timestamp = meta.get("timestamp")
    return Document(
        subject, str(timestamp) if timestamp else None, sorted(seen.values(), key=lambda c: c.name)
    )


# ---------------------------------------------------------------- where SBOMs come from


def sbom_dir(config: ConfigBundle, rules: SbomRules) -> Path:
    if rules.dir:
        return Path(rules.dir).expanduser()
    base = config.files.get("rules")
    return (base.parent if base else Path("config")) / "sbom"


def read_file(path: Path) -> bytes:
    if path.stat().st_size > MAX_BYTES:
        raise SbomError(f"larger than {MAX_BYTES // 2**20} MB")
    return path.read_bytes()


def fetch_url(client: httpx.Client, source: SbomUrl) -> bytes:
    headers = {"Accept": "application/vnd.cyclonedx+json, application/json"}
    if source.token_env:
        token = os.environ.get(source.token_env)
        if not token:
            raise SbomError(f"{source.token_env} is not set in .env")
        headers["Authorization"] = f"Bearer {token}"
    verify: Any = True
    if not source.verify_tls:
        verify = False
    elif source.ca_file:
        from waldo.sources.wazuh import tls_context

        verify = tls_context(source.ca_file, True)
    try:
        if verify is True:
            r = client.get(source.url, headers=headers, timeout=120.0, follow_redirects=True)
        else:
            with httpx.Client(verify=verify, headers=client.headers) as own:
                r = own.get(source.url, headers=headers, timeout=120.0, follow_redirects=True)
    except httpx.HTTPError as exc:
        raise SbomError(f"download failed: {type(exc).__name__}") from None
    if r.status_code != 200:
        raise SbomError(f"download failed: HTTP {r.status_code}")
    if len(r.content) > MAX_BYTES:
        raise SbomError(f"larger than {MAX_BYTES // 2**20} MB")
    return r.content


def read_ssh(source: SbomSsh) -> bytes:
    ssh = shutil.which("ssh")
    if ssh is None:
        raise SbomError("ssh is not installed")
    try:
        done = subprocess.run(  # noqa: S603 - fixed arguments, host and path checked by the schema
            [ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", source.host, "cat", "--", source.path],
            capture_output=True,
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SbomError("ssh did not finish in 5 minutes") from None
    if done.returncode != 0:
        last = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
        raise SbomError(f"ssh failed: {last[0][:200]}")
    if len(done.stdout) > MAX_BYTES:
        raise SbomError(f"larger than {MAX_BYTES // 2**20} MB")
    return done.stdout


def syft_path() -> str | None:
    return shutil.which("syft")


def scan_image(image: str, syft: str) -> bytes:
    if image.startswith("-"):
        raise SbomError("an image reference cannot start with '-'")
    try:
        done = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [syft, "scan", "-q", image, "-o", "cyclonedx-json"],
            capture_output=True,
            timeout=SYFT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SbomError(f"syft did not finish in {SYFT_TIMEOUT // 60} minutes") from None
    if done.returncode != 0:
        last = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
        raise SbomError(f"syft failed: {last[0][:200]}")
    return done.stdout


def gather(
    client: httpx.Client, config: ConfigBundle, rules: SbomRules
) -> Iterator[tuple[str, Callable[[], bytes]]]:
    """(source, reader) for every configured SBOM; readers run lazily so one failure is one source."""
    folder = sbom_dir(config, rules)
    if folder.is_dir():
        for path in sorted(folder.glob("*.json")):
            if path.is_file():
                yield (
                    f"file:{path.name.removesuffix('.json').removesuffix('.cdx')}",
                    partial(read_file, path),
                )
    for source in rules.urls:
        yield f"url:{source.name}", partial(fetch_url, client, source)
    for remote in rules.ssh:
        yield f"ssh:{remote.name}", partial(read_ssh, remote)
    if rules.images:
        syft = syft_path()
        for image in rules.images:
            if syft is None:
                yield f"image:{image}", _no_syft
            else:
                yield f"image:{image}", partial(scan_image, image, syft)


def _no_syft() -> bytes:
    raise SbomError("syft is not installed (brew install syft)")


# ---------------------------------------------------------------- the run


@dataclass
class SbomReport:
    read: int = 0
    unchanged: int = 0
    failed: list[tuple[str, str]] = field(default_factory=list)
    components: int = 0
    asked: int = 0  # purls sent to OSV
    alerts: list[str] = field(default_factory=list)


def run_sbom(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    *,
    force: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> SbomReport | None:
    rules = config.rules.sbom
    if rules is None:
        return None
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last and now - datetime.fromisoformat(last[0]) < rules.every:
        return None
    report = SbomReport()
    stamp = now.isoformat()
    present = set()
    for source, reader in gather(client, config, rules):
        present.add(source)
        before = conn.execute("SELECT digest FROM sbom_documents WHERE source = ?", (source,)).fetchone()
        try:
            raw = reader()
            digest = hashlib.sha256(raw).hexdigest()
            if before and before[0] == digest:
                conn.execute("UPDATE sbom_documents SET fetched_at = ?, checked_at = ?, error = NULL"
                             " WHERE source = ?", (stamp, stamp, source))  # fmt: skip
                report.unchanged += 1
                continue
            doc = parse(raw)
        except (SbomError, OSError) as exc:
            error = str(exc) if isinstance(exc, SbomError) else f"cannot read: {type(exc).__name__}"
            report.failed.append((source, error))
            log.warning("sbom failed", source=source, error=error)
            conn.execute(
                "INSERT INTO sbom_documents (source, fetched_at, checked_at, error) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(source) DO UPDATE SET checked_at = excluded.checked_at, error = excluded.error",
                (source, stamp, stamp, error),
            )
            continue
        conn.execute(
            "INSERT INTO sbom_documents (source, subject, generated_at, fetched_at, checked_at, digest,"
            " components, error) VALUES (?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT(source) DO UPDATE SET"
            " subject = excluded.subject, generated_at = excluded.generated_at,"
            " fetched_at = excluded.fetched_at, checked_at = excluded.checked_at,"
            " digest = excluded.digest, components = excluded.components, error = NULL",
            (source, doc.subject, doc.generated_at, stamp, stamp, digest, len(doc.components)),
        )
        conn.execute("DELETE FROM sbom_components WHERE source = ?", (source,))
        conn.executemany("INSERT OR IGNORE INTO sbom_components (source, name, version, purl, type)"
                         " VALUES (?, ?, ?, ?, ?)",
                         [(source, c.name, c.version, c.purl, c.type) for c in doc.components])  # fmt: skip
        report.read += 1
    # an SBOM that is no longer configured (file removed, URL dropped) is forgotten
    for (gone,) in conn.execute("SELECT source FROM sbom_documents").fetchall():
        if gone not in present:
            conn.execute("DELETE FROM sbom_components WHERE source = ?", (gone,))
            conn.execute("DELETE FROM sbom_documents WHERE source = ?", (gone,))
    report.components = conn.execute("SELECT count(*) FROM sbom_components").fetchone()[0]
    _rescore(conn, map_sbom_versions(conn, config))
    if rules.osv:
        try:
            report.asked = ask_osv(conn, client, now, sleep)
        except httpx.HTTPError as exc:
            log.warning("osv failed", error=type(exc).__name__)
    report.alerts = strong_alerts(conn, now)
    _send_alerts(client, config, rules, report.alerts, sleep)
    conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                 " value = excluded.value", (LAST_KEY, stamp))  # fmt: skip
    log.info("sbom checked", read=report.read, unchanged=report.unchanged, failed=len(report.failed),
             components=report.components, osv_asked=report.asked, alerts=len(report.alerts))  # fmt: skip
    return report


# ---------------------------------------------------------------- watch items


def owns_component(item: WatchItem, name: str, purl: str) -> bool:
    """Conservative on purpose: an SBOM of one application lists hundreds of libraries, and a
    library named like a product (keycloak-core) is not the product."""
    if purl and item.match.purl and purl_base(purl) in {purl_base(p) for p in item.match.purl}:
        return True
    lowered = name.lower()
    if item.match.packages:
        return lowered in {p.lower() for p in item.match.packages}
    return lowered in {item.name.lower(), item.id.lower()}


def map_sbom_versions(conn: sqlite3.Connection, config: ConfigBundle) -> set[str]:
    """Rebuild sbom_item_versions; returns the items whose versions changed."""
    items = [i for i in config.watchlist.items if i.active]
    before: dict[str, set[str]] = {}
    for row in conn.execute("SELECT watch_id, package, version FROM sbom_item_versions"):
        before.setdefault(row[0], set()).add(f"{row[1]} {row[2]}")
    rows = conn.execute("SELECT name, version, purl, count(DISTINCT source) AS n FROM sbom_components"
                        " GROUP BY name, version, purl").fetchall()  # fmt: skip
    counts: dict[tuple[str, str, str], int] = {}
    for row in rows:
        for item in items:
            if owns_component(item, row["name"], row["purl"]):
                k = (item.id, row["name"], row["version"])
                counts[k] = counts.get(k, 0) + row["n"]
    conn.execute("DELETE FROM sbom_item_versions")
    conn.executemany("INSERT INTO sbom_item_versions (watch_id, package, version, hosts) VALUES (?, ?, ?, ?)",
                     [(*k, n) for k, n in counts.items()])  # fmt: skip
    after: dict[str, set[str]] = {}
    for watch_id, name, version in counts:
        after.setdefault(watch_id, set()).add(f"{name} {version}")
    return {w for w in before.keys() | after.keys() if before.get(w) != after.get(w)}


def _rescore(conn: sqlite3.Connection, changed: set[str]) -> None:
    if not changed:
        return
    from waldo.epss import queue_rescore

    marks = ",".join("?" * len(changed))
    keys = [r[0] for r in conn.execute(
        f"SELECT DISTINCT threat_key FROM matches WHERE watch_id IN ({marks})", sorted(changed))]  # noqa: S608  # fmt: skip
    queue_rescore(conn, keys)


# ---------------------------------------------------------------- OSV


def ask_osv(conn: sqlite3.Connection, client: httpx.Client, now: datetime,
            sleep: Callable[[float], None] = time.sleep) -> int:  # fmt: skip
    """Ask OSV about versioned purls not asked within a day; fetch details of new advisories."""
    due = (now - OSV_EVERY).isoformat()
    purls = [r[0] for r in conn.execute(
        "SELECT DISTINCT c.purl FROM sbom_components c LEFT JOIN sbom_osv o ON o.purl = c.purl"
        " WHERE c.purl LIKE 'pkg:%@%' AND (o.checked_at IS NULL OR o.checked_at < ?)", (due,))]  # fmt: skip
    stamp = now.isoformat()
    for start in range(0, len(purls), BATCH):
        chunk = purls[start : start + BATCH]
        r = client.post(OSV_BATCH, json={"queries": [{"package": {"purl": p}} for p in chunk]}, timeout=120.0)
        r.raise_for_status()
        results = r.json().get("results", [])
        if len(results) != len(chunk):
            raise httpx.DecodingError("OSV answered a different number of results")
        for purl, result in zip(chunk, results, strict=True):
            ids = [v["id"] for v in (result or {}).get("vulns", []) if isinstance(v, dict) and v.get("id")]
            conn.execute("DELETE FROM sbom_vulns WHERE purl = ?", (purl,))
            conn.executemany("INSERT OR IGNORE INTO sbom_vulns (purl, vuln) VALUES (?, ?)",
                             [(purl, i) for i in ids])  # fmt: skip
            conn.execute("INSERT INTO sbom_osv (purl, checked_at) VALUES (?, ?) ON CONFLICT(purl)"
                         " DO UPDATE SET checked_at = excluded.checked_at", (purl, stamp))  # fmt: skip
        sleep(0.5)
    stale = (now - DETAILS_EVERY).isoformat()
    missing = [r[0] for r in conn.execute(
        "SELECT DISTINCT v.vuln FROM sbom_vulns v LEFT JOIN osv_vulns o ON o.id = v.vuln"
        " WHERE o.id IS NULL OR o.fetched_at < ? LIMIT ?", (stale, MAX_DETAILS))]  # fmt: skip
    for vuln in missing:
        r = client.get(OSV_VULN.format(id=vuln), timeout=60.0)
        if r.status_code == 404:
            continue
        r.raise_for_status()
        store_advisory(conn, r.json(), stamp)
        sleep(0.1)
    # advisories nobody points at any more
    conn.execute("DELETE FROM osv_vulns WHERE id NOT IN (SELECT vuln FROM sbom_vulns)")
    conn.execute("DELETE FROM sbom_osv WHERE purl NOT IN (SELECT purl FROM sbom_components)")
    conn.execute("DELETE FROM sbom_vulns WHERE purl NOT IN (SELECT purl FROM sbom_components)")
    return len(purls)


def store_advisory(conn: sqlite3.Connection, data: dict[str, Any], stamp: str) -> None:
    fixed: dict[str, str] = {}
    for affected in data.get("affected", []):
        purl = (affected.get("package") or {}).get("purl")
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if purl and event.get("fixed"):
                    fixed.setdefault(purl_base(purl), event["fixed"])
    severity = (data.get("database_specific") or {}).get("severity")
    conn.execute(
        "INSERT OR REPLACE INTO osv_vulns (id, aliases, summary, severity, fixed, fetched_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (data["id"], json.dumps(sorted({data["id"], *data.get("aliases", [])})),
         (data.get("summary") or "")[:300],
         str(severity).upper() if severity else None, json.dumps(fixed), stamp),
    )  # fmt: skip


# ---------------------------------------------------------------- findings


@dataclass
class SbomFinding:
    name: str
    version: str
    purl: str
    vuln: str
    cve: str | None
    summary: str
    severity: str | None
    fixed: str | None
    sources: list[str]
    signals: list[str]  # attacked, kev, exploited, epss
    epss: float | None

    @property
    def strong(self) -> bool:
        return any(s in STRONG for s in self.signals)

    def rank(self) -> tuple[int, int, float]:
        sev = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}.get(self.severity or "", 4)
        strong = min((STRONG.index(s) for s in self.signals if s in STRONG), default=len(STRONG))
        return strong, sev, -(self.epss or 0.0)


def sbom_findings(conn: sqlite3.Connection, now: datetime) -> list[SbomFinding]:
    """Every (component, advisory) in the current SBOMs, strongest first."""
    from waldo.attacks import attacked_cves

    attacked = attacked_cves(conn, now)
    rows = conn.execute(
        "SELECT c.name, c.version, c.purl, group_concat(DISTINCT c.source) AS sources, v.vuln,"
        " o.aliases, o.summary, o.severity, o.fixed FROM sbom_components c"
        " JOIN sbom_vulns v ON v.purl = c.purl LEFT JOIN osv_vulns o ON o.id = v.vuln"
        " GROUP BY c.purl, v.vuln"
    ).fetchall()
    out = []
    for row in rows:
        aliases = json.loads(row["aliases"]) if row["aliases"] else [row["vuln"]]
        cve = next((a for a in sorted(aliases) if a.startswith("CVE-")), None)
        threat = None
        if cve:
            threat = conn.execute(
                "SELECT t.kev, t.exploit_maturity, t.epss FROM threat_ids i"
                " JOIN threats t ON t.key = i.threat_key"
                " WHERE i.ident = ?", (cve,)).fetchone()  # fmt: skip
        signals = []
        if cve and cve in attacked:
            signals.append("attacked")
        if threat and threat["kev"]:
            signals.append("kev")
        if threat and threat["exploit_maturity"] in ("exploited", "weaponized"):
            signals.append("exploited")
        epss = threat["epss"] if threat else None
        if epss is not None and epss >= 0.1:
            signals.append("epss")
        fixed = json.loads(row["fixed"]).get(purl_base(row["purl"])) if row["fixed"] else None
        out.append(SbomFinding(row["name"], row["version"], row["purl"], row["vuln"], cve,
                               row["summary"] or "", row["severity"], fixed,
                               sorted(row["sources"].split(",")), signals, epss))  # fmt: skip
    return sorted(out, key=lambda f: (f.rank(), f.name))


SIGNAL_TEXT = {"attacked": "🎯 attacked now", "kev": "in CISA KEV", "exploited": "exploited in the wild"}


def alert_text(f: SbomFinding) -> str:
    what = ", ".join(SIGNAL_TEXT[s] for s in f.signals if s in SIGNAL_TEXT)
    ident = f.cve or f.vuln
    lines = [
        f"📦 <b>{html.escape(f.name)} {html.escape(f.version)}: {html.escape(ident)}</b> – {what}",
        f"In: {html.escape(', '.join(source_label(s) for s in f.sources[:4]))}"
        + (f" and {len(f.sources) - 4} more" if len(f.sources) > 4 else ""),
    ]
    if f.summary:
        lines.append(html.escape(f.summary))
    lines.append(
        f"Fix: update to {html.escape(f.fixed)} or later" if f.fixed else "Fix: no fixed version yet"
    )
    lines.append(
        f'<a href="https://osv.dev/vulnerability/{html.escape(f.vuln)}">OSV {html.escape(f.vuln)}</a>'
    )
    return "\n".join(lines)


def source_label(source: str) -> str:
    """'image:n8nio/n8n:1.2' → 'n8nio/n8n:1.2 (image)'."""
    kind, _, name = source.partition(":")
    return f"{name} ({kind})" if kind in ("image", "url", "ssh") else name


def strong_alerts(conn: sqlite3.Connection, now: datetime) -> list[str]:
    """Messages for strong (component, advisory) pairs not told yet; the first run is history."""
    seeded = conn.execute("SELECT 1 FROM meta WHERE key = ?", (SEEDED_KEY,)).fetchone() is not None
    told = {(r[0], r[1]) for r in conn.execute("SELECT purl, vuln FROM sbom_alerts")}
    out: list[str] = []
    by_component: dict[str, list[SbomFinding]] = {}
    for f in sbom_findings(conn, now):
        if f.strong and (f.purl, f.vuln) not in told:
            by_component.setdefault(f.purl, []).append(f)
    for findings in by_component.values():
        for f in findings:
            conn.execute("INSERT OR IGNORE INTO sbom_alerts (purl, vuln, created_at, status)"
                         " VALUES (?, ?, ?, ?)",
                         (f.purl, f.vuln, now.isoformat(), "sent" if seeded else "seed"))  # fmt: skip
        if seeded:
            text = alert_text(findings[0])
            if len(findings) > 1:
                more = ", ".join(x.cve or x.vuln for x in findings[1:6])
                text += f"\nAlso: {html.escape(more)}"
            out.append(text)
    if not seeded and conn.execute("SELECT 1 FROM sbom_osv LIMIT 1").fetchone():
        conn.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (SEEDED_KEY, now.isoformat()))
    return out


def _send_alerts(client: httpx.Client, config: ConfigBundle, rules: SbomRules, alerts: list[str],
                 sleep: Callable[[float], None]) -> None:  # fmt: skip
    from waldo.notify.channels import SendError
    from waldo.reports import _send

    if not rules.channels:
        return
    if len(alerts) > 20:  # a new SBOM full of old trouble: the rest is in `waldo sbom`
        more = f"📦 <b>{len(alerts) - 19} more SBOM components with exploited vulnerabilities</b>"
        alerts = [*alerts[:19], more + "\nSee <code>waldo sbom</code> or the dashboard."]
    for text in alerts:
        for ref in rules.channels:
            try:
                _send(client, config, ref, text)
            except SendError as exc:
                log.warning("sbom alert failed", channel=ref, error=str(exc))
            sleep(1.0)


@dataclass
class SbomSummary:
    documents: int
    stale: list[str]
    failed: list[tuple[str, str]]
    components: int
    vulnerable: int  # components with at least one advisory
    strong: int  # components with an attacked / KEV / exploited advisory


def made_at(generated_at: str | None, fetched_at: str) -> datetime:
    """When the SBOM was made: its own timestamp, else when Waldo first read this version of it."""
    for value in (generated_at, fetched_at):
        try:
            when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue
        return when if when.tzinfo else when.replace(tzinfo=UTC)
    return datetime.min.replace(tzinfo=UTC)


def summary(conn: sqlite3.Connection, rules: SbomRules, now: datetime) -> SbomSummary:
    docs = conn.execute("SELECT source, generated_at, fetched_at, error FROM sbom_documents").fetchall()
    stale = [d["source"] for d in docs
             if not d["error"]
             and now - made_at(d["generated_at"], d["fetched_at"]) > rules.max_age]  # fmt: skip
    findings = sbom_findings(conn, now)
    return SbomSummary(
        documents=len(docs),
        stale=stale,
        failed=[(d["source"], d["error"]) for d in docs if d["error"]],
        components=conn.execute("SELECT count(DISTINCT name || version) FROM sbom_components").fetchone()[0],
        vulnerable=len({f.purl for f in findings}),
        strong=len({f.purl for f in findings if f.strong}),
    )
