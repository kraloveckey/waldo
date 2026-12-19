"""Version probes (ADR-042): software that is not a package – /opt/jenkins, a Grafana container –
reports its own version over HTTP, and Waldo asks. Every 6 hours, GET only, no credentials.

Examples (watchlist ``deployed.probe``):

* Jenkins – any page carries the ``X-Jenkins`` header: ``{url: https://jenkins.lan/login, header: X-Jenkins}``
* Grafana – ``{url: https://grafana.lan/api/health, json_path: version}``
* Nextcloud – ``{url: https://cloud.lan/status.php, json_path: versionstring}``

The answer joins the item's installed versions (as ``deployed.version`` does) and its findings are
scored again when it changes. A failed probe keeps the last known version and shows in
``waldo doctor``.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta
from typing import Any

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import VersionProbe
from waldo.logs import get_logger

log = get_logger(__name__)

EVERY = timedelta(hours=6)
LAST_KEY = "probes.last"
VERSION_RE = re.compile(r"v?(\d+(?:\.\d+)+(?:[-+.][0-9A-Za-z.]+)?)")


class ProbeError(RuntimeError):
    pass


def _dig(data: Any, path: str) -> Any:
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def ask(probe: VersionProbe, client: httpx.Client | None = None) -> str:
    verify: bool | str = (probe.ca_file or True) if probe.verify_tls else False
    own = client is None
    http = client or httpx.Client(verify=verify, timeout=httpx.Timeout(10.0), headers={"User-Agent": "waldo"})
    try:
        response = http.get(str(probe.url))
    except httpx.HTTPError as exc:
        raise ProbeError(f"{type(exc).__name__}") from None
    finally:
        if own:
            http.close()
    if probe.header:
        value = response.headers.get(probe.header)
        if not value:
            raise ProbeError(f"HTTP {response.status_code}, no {probe.header} header")
    elif probe.json_path:
        try:
            value = _dig(response.json(), probe.json_path)
        except ValueError:
            raise ProbeError(f"HTTP {response.status_code}, not JSON") from None
        if value is None:
            raise ProbeError(f"HTTP {response.status_code}, no {probe.json_path}")
    else:
        assert probe.regex is not None
        found = re.search(probe.regex, response.text)
        if not found:
            raise ProbeError(f"HTTP {response.status_code}, the regex found nothing")
        value = found[1] if found.groups() else found[0]
    clean = VERSION_RE.search(str(value))
    if not clean:
        raise ProbeError(f"not a version: {str(value)[:40]!r}")
    return clean[1]


def run_probes(
    conn: sqlite3.Connection, config: ConfigBundle, now: datetime, *, force: bool = False
) -> list[str]:
    """Ask every probe when due; returns the items whose version changed."""
    items = [i for i in config.watchlist.items if i.active and i.deployed and i.deployed.probe]
    if not items:
        return []
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last and now - datetime.fromisoformat(last[0]) < EVERY:
        return []
    changed = []
    for item in items:
        assert item.deployed and item.deployed.probe
        before = conn.execute("SELECT version FROM item_probes WHERE watch_id = ?", (item.id,)).fetchone()
        try:
            version: str | None = ask(item.deployed.probe)
            error = None
        except ProbeError as exc:
            version, error = (before[0] if before else None), str(exc)
            log.warning("version probe failed", item=item.id, error=error)
        conn.execute(
            "INSERT INTO item_probes (watch_id, version, checked_at, error) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(watch_id) DO UPDATE SET version = excluded.version,"
            " checked_at = excluded.checked_at, error = excluded.error",
            (item.id, version, now.isoformat(), error),
        )
        if version and (before is None or before[0] != version):
            changed.append(item.id)
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY, now.isoformat()),
    )
    if changed:
        from waldo.epss import queue_rescore

        marks = ",".join("?" * len(changed))
        keys = [r[0] for r in conn.execute(
            f"SELECT DISTINCT threat_key FROM matches WHERE watch_id IN ({marks})", changed)]  # noqa: S608  # fmt: skip
        queue_rescore(conn, keys)
    return changed
