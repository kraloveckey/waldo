"""Release watch (ADR-045): new versions of what you run, and the end of its support.

For every watch item with ``releases`` (every ``release_defaults.interval``, 6 h):

* **GitHub** – the repository's releases (drafts never, pre-releases only with
  ``include_prerelease``), its tags when it publishes no releases; ETag, so an unchanged list
  costs nothing against the rate limit;
* **Docker Hub** – the image's tags that look like versions;
* **web** – ``version_re`` on a page, for products without an API.

A new version is classified against the highest one known before it: major, minor or patch; it is
a **security** release when its notes name a CVE or say "security" / "vulnerability". Notes that
name a CVE of an open finding of the item set ``release.fixes_open_finding``. The level comes from
``rules.release``; routes with ``domain: release`` decide where it goes – instant routes now,
digest routes into the weekly report. The first look at an item is history: nothing is sent.

**End of life** – items with ``eol`` (an endoflife.date slug): for every release line you run
(your versions from Wazuh, probes or ``deployed.version``, or ``eol_cycles``), a warning 90, 30 and
0 days before the line's end of support, once per threshold.
"""

from __future__ import annotations

import html
import json
import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

import httpx

from waldo.audience import environment, is_private
from waldo.config.loader import ConfigBundle
from waldo.config.schema import WatchItem
from waldo.core.models import Level
from waldo.logs import get_logger
from waldo.score import evaluate
from waldo.versions import VersionKey, installed, key, upstream

log = get_logger(__name__)

# a security release names a CVE or GHSA, or says so; the bare word "security" is not enough
# (Security Onion, a "Security" changelog heading, SecurityContext)
SECURITY_RE = re.compile(
    r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3}|vulnerabilit(?:y|ies)"
    r"|security (?:fix|fixes|issue|issues|update|updates|release|patch|patches|advisory|bug|bugs|problem))\b",
    re.I,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
TAG_RE = re.compile(r"^v?(\d+(?:\.\d+){1,3})$")
EOL_THRESHOLDS = (90, 30, 0)
STALE_RELEASE = timedelta(days=14)
EOL_SEEDED = "eol.seeded"
UPSERT_META = (
    "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
)
ICON = {"major": "🚀", "minor": "✨", "patch": "🩹", "security": "🛡"}
SEP = " | "


@dataclass
class Release:
    version: str
    url: str | None
    published: str | None
    notes: str
    prerelease: bool = False


# ---------------------------------------------------------------- providers


def github(
    client: httpx.Client, repo: str, token: str | None, etag: str | None
) -> tuple[list[Release] | None, str | None]:
    """(releases, new ETag); None when unchanged (304)."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if etag:
        headers["If-None-Match"] = etag
    r = client.get(f"https://api.github.com/repos/{repo}/releases", params={"per_page": 30}, headers=headers)
    if r.status_code == 304:
        return None, etag
    r.raise_for_status()
    data = r.json()
    if not isinstance(data, list):
        raise ValueError("GitHub releases: not a list")
    out = [
        Release(
            str(x.get("tag_name", "")),
            x.get("html_url"),
            x.get("published_at"),
            str(x.get("body") or ""),
            bool(x.get("prerelease")),
        )
        for x in data
        if isinstance(x, dict) and not x.get("draft")
    ]
    if not out:  # some projects only tag (nginx/nginx did for years)
        t = client.get(
            f"https://api.github.com/repos/{repo}/tags",
            params={"per_page": 30},
            headers={k: v for k, v in headers.items() if k != "If-None-Match"},
        )
        t.raise_for_status()
        out = [
            Release(str(x["name"]), f"https://github.com/{repo}/releases/tag/{x['name']}", None, "")
            for x in t.json()
        ]
    return out, r.headers.get("etag")


def dockerhub(client: httpx.Client, image: str) -> list[Release]:
    repo = image if "/" in image else f"library/{image}"
    r = client.get(
        f"https://hub.docker.com/v2/repositories/{repo}/tags",
        params={"page_size": 50, "ordering": "last_updated"},
    )
    r.raise_for_status()
    return [
        Release(
            x["name"], f"https://hub.docker.com/r/{repo}/tags?name={x['name']}", x.get("last_updated"), ""
        )
        for x in r.json().get("results", [])
        if TAG_RE.match(x.get("name", ""))
    ]


def web(client: httpx.Client, url: str, version_re: str) -> list[Release]:
    r = client.get(url, follow_redirects=True)
    r.raise_for_status()
    seen: dict[str, Release] = {}
    for m in re.finditer(version_re, r.text):
        seen.setdefault(m.group(1), Release(m.group(1), url, None, r.text[m.start() : m.start() + 400]))
    return list(seen.values())


# ---------------------------------------------------------------- classification


def clean(version: str) -> str:
    """v26.4.2, release-1.27.3, n8n@1.80.0, wazuh-v4.14.1 → the version."""
    v = version.strip().rsplit("@", 1)[-1]
    return re.sub(
        r"^(?:[a-z][a-z0-9_-]*?[-_])?(?:v|release-|rel[-_]?|version[-_ ]?)?(?=\d)", "", v, flags=re.I
    )


def kind_of(new: VersionKey, previous: VersionKey | None) -> str:
    """1.0 → 1.0.1 is a patch: both are read as three parts (key() drops trailing zeros)."""
    if previous is None:
        return "minor"
    a, b = (*new, 0, 0, 0)[:3], (*previous, 0, 0, 0)[:3]
    if a[0] != b[0]:
        return "major"
    return "minor" if a[1] != b[1] else "patch"


class Outgoing(str):
    """A message text that knows its level: Telegram sends it silently at the channel's silent_levels."""

    level: Level

    def __new__(cls, text: str, level: Level) -> Outgoing:
        obj = super().__new__(cls, text)
        obj.level = level
        return obj


def fixed_by(conn: sqlite3.Connection, config: ConfigBundle, watch_id: str, version: str) -> dict[str, int]:
    """Open findings of the item whose advisories name ``version`` as the fix: a release can be a
    security release although its notes say nothing (Keycloak 26.8.3, ADR-067). CVE → finding id."""
    from waldo.notify.message import build_message

    rows = conn.execute(
        "SELECT f.id, f.threat_key FROM findings f WHERE f.watch_id = ? AND f.domain = 'security'"
        " AND f.level > 0 AND f.state NOT IN ('acked', 'muted')",
        (watch_id,),
    ).fetchall()
    out: dict[str, int] = {}
    for row in rows:
        try:
            fixed = build_message(conn, int(row["id"]), config).fixed_in
        except (KeyError, ValueError):
            continue
        if any(clean(f) == version for f in fixed):
            out[row["threat_key"]] = int(row["id"])
    return out


def open_findings(conn: sqlite3.Connection, watch_id: str) -> dict[str, int]:
    """CVE id → finding id of the item's findings nobody marked done."""
    rows = conn.execute(
        "SELECT i.ident, f.id FROM findings f JOIN threat_ids i ON i.threat_key = f.threat_key"
        " WHERE f.watch_id = ? AND f.state NOT IN ('acked', 'muted') AND i.ident LIKE 'CVE-%'",
        (watch_id,),
    )
    return {r[0]: r[1] for r in rows}


def levels(config: ConfigBundle, ctx: dict[str, Any]) -> tuple[Level, list[str]]:
    verdict = evaluate(config.rules.release, [], ctx)
    return verdict.level, verdict.reasons


def routes(config: ConfigBundle, level: Level, kind: str | None = None) -> tuple[list[str], bool]:
    """(instant channels, goes to the weekly report). ``kind``: major | minor | patch | security | eol;
    a route with ``types`` takes only those (ADR-067)."""
    instant, digest = [], False
    for r in config.rules.routes:
        if r.domain == "release" and level in r.levels and (not r.types or kind is None or kind in r.types):
            if r.mode == "instant":
                instant += r.channels
            else:
                digest = True
    return list(dict.fromkeys(instant)), digest


def _yours(conn: sqlite3.Connection, item: WatchItem) -> str | None:
    found: dict[str, int] = {}  # one version once: nginx and nginx-common are the same hosts
    for i in installed(conn, item):
        v = i.version.split(":", 1)[-1] if re.match(r"^\d+:", i.version) else i.version
        found[v] = max(found.get(v, 0), i.hosts or 0)
    if not found:
        return None
    ordered = sorted(found.items(), key=lambda x: -x[1])
    shown = [v + (f" on {h} host{'s' if h != 1 else ''}" if h else "") for v, h in ordered[:3]]
    return ", ".join(shown) + (f" +{len(ordered) - 3} versions" if len(ordered) > 3 else "")


def release_text(
    item: WatchItem,
    rel: Release,
    kind: str,
    security: bool,
    cves: list[str],
    fixes: dict[str, int],
    reasons: list[str],
    yours: str | None,
) -> str:
    e = html.escape
    tag = "security" if security else kind
    lines = [f"{ICON[tag]} <b>{e(item.name)} {e(clean(rel.version))}</b>{SEP}{tag} release"]
    if reasons:  # "major release: possible breaking changes" under "… | major release"
        reason = reasons[0].removeprefix(f"{tag} release").lstrip(": ").strip()
        if reason:
            lines.append(f"<i>{e(reason[0].upper() + reason[1:])}</i>")
    lines.append("")
    if fixes:
        fixed = ", ".join(f"{c} (#{fixes[c]})" for c in sorted(fixes))
        lines.append(f"🔐 <b>Fixes your open findings:</b> {e(fixed)}")
    elif cves:
        lines.append(
            f"🔐 <b>Fixes:</b> {e(', '.join(cves[:8]))}" + (f" +{len(cves) - 8}" if len(cves) > 8 else "")
        )
    if yours:
        lines.append(f"🖥 <b>Yours:</b> {e(yours)}")
    if rel.published:
        lines.append(f"📅 <b>Published:</b> {e(rel.published[:10])}")
    if rel.url:
        lines.append(f'🔗 <a href="{e(rel.url)}">Release notes</a>')
    return "\n".join(lines)


# ---------------------------------------------------------------- one item


def check_item(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    item: WatchItem,
    now: datetime,
    token: str | None,
) -> list[tuple[str, list[str]]]:
    """New releases of one item: (text, instant channels) to send; stores what it saw."""
    spec = item.releases
    assert spec is not None
    etag_key = f"release.etag:{item.id}"
    found: list[Release] | None
    if spec.github:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (etag_key,)).fetchone()
        found, etag = github(client, spec.github, token, row[0] if row else None)
        if etag:
            conn.execute(UPSERT_META, (etag_key, etag))
    elif spec.dockerhub:
        found = dockerhub(client, spec.dockerhub)
    else:
        assert spec.web is not None
        found = web(client, str(spec.web.url), spec.web.version_re)
    if found is None:
        return []
    prerelease_ok = spec.include_prerelease or config.sources.release_defaults.include_prerelease
    candidates: list[tuple[Release, VersionKey]] = []
    for r in found:
        k = key(clean(r.version))
        if k is not None and (prerelease_ok or not r.prerelease):
            candidates.append((r, k))
    known = {r[0] for r in conn.execute("SELECT version FROM releases WHERE watch_id = ?", (item.id,))}
    seeding = not known
    keys = [k for k in (key(v) for v in known) if k is not None]
    best: VersionKey | None = max(keys) if keys else None
    out: list[tuple[str, list[str]]] = []
    fixes_map = open_findings(conn, item.id) if not seeding else {}
    for rel, k in sorted(candidates, key=lambda c: c[1]):
        version = clean(rel.version)
        if version in known:
            continue
        # an older line that got a patch (26.0.8 after 26.4.0) is a patch of its own line
        kind = "patch" if best is not None and k <= best else kind_of(k, best)
        cves = sorted(set(CVE_RE.findall(rel.notes)))
        security = bool(SECURITY_RE.search(rel.notes))
        fixes = {c: fixes_map[c] for c in cves if c in fixes_map}
        if not seeding:  # the notes may be silent: advisories that name this version as the fix
            named = fixed_by(conn, config, item.id, version)
            fixes |= named
            cves = sorted(set(cves) | {k for k in named if k.startswith("CVE-")})
            security = security or bool(named)
        ctx = {
            "release.type": "security" if security else kind,
            "release.fixes_open_finding": bool(fixes),
            "eol_days": None,
            "criticality": item.criticality,
            "exposure": item.exposure,
        }
        level, reasons = levels(config, ctx)
        wanted = kind in spec.notify or (security and "security" in spec.notify) or bool(fixes)
        sent = 0
        # a version first read now but published long ago (a tag format Waldo learned to read)
        # is history, not news
        old = rel.published is not None and rel.published[:10] < (now - STALE_RELEASE).date().isoformat()
        if not seeding and not old and wanted and level is not Level.DROP:
            channels, digest = routes(config, level, "security" if security else kind)
            if channels:
                yours = _yours(conn, item)
                mine = [c for c in channels if is_private(config, c)]
                general = [c for c in channels if c not in mine]
                if mine:
                    text = release_text(item, rel, kind, security, cves, fixes, reasons, yours)
                    out.append((Outgoing(text, level), mine))
                if general:  # the same release without your versions (ADR-055)
                    text = release_text(item, rel, kind, security, cves, fixes, reasons, None)
                    out.append((Outgoing(text, level), general))
                sent = 1
            elif digest:
                sent = 2  # the weekly report lists it
        conn.execute(
            "INSERT OR IGNORE INTO releases (watch_id, version, kind, security, cves, url, published_at,"
            " seen_at, level, sent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                item.id,
                version,
                kind,
                int(security),
                json.dumps(cves),
                rel.url,
                rel.published,
                now.isoformat(),
                level.name,
                sent,
            ),
        )
        known.add(version)
        if best is None or k > best:
            best = k
    return out


# ---------------------------------------------------------------- end of life


EOL_REPO = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/{branch}/products/{slug}.md"


def eol_lines(client: httpx.Client, slug: str, down: set[str] | None = None) -> list[dict[str, Any]]:
    """Release lines of a product: the endoflife.date API, or – when the API cannot be reached
    (a DNS filter that blocks the .date zone) – the same open data in the project's GitHub repo.
    ``down`` remembers for the rest of a run that the API is unreachable."""
    down = down if down is not None else set()
    if "eol-api" not in down:
        try:
            r = client.get(f"https://endoflife.date/api/v1/products/{slug}/")
            r.raise_for_status()
            return list((r.json().get("result") or {}).get("releases") or [])
        except httpx.TransportError as exc:
            down.add("eol-api")
            log.info(
                "endoflife.date API not reachable: reading its data from GitHub", error=type(exc).__name__
            )
    return eol_lines_github(client, slug)


def eol_lines_github(client: httpx.Client, slug: str) -> list[dict[str, Any]]:
    """products/<slug>.md: YAML front matter with releases (releaseCycle, eol, latest), mapped to
    the API's shape (name, eolFrom, isEol, latest.name)."""
    import yaml

    for branch in ("master", "main"):
        r = client.get(EOL_REPO.format(branch=branch, slug=slug))
        if r.status_code == 404:
            continue
        r.raise_for_status()
        parts = r.text.split("---", 2)
        if len(parts) < 3:
            raise ValueError(f"endoflife.date/{slug}: no front matter")
        meta = yaml.safe_load(parts[1]) or {}
        out = []
        for rel in meta.get("releases") or []:
            eol = rel.get("eol")
            ends = str(eol) if eol not in (True, False, None) else None
            latest = rel.get("latest")
            out.append({"name": str(rel.get("releaseCycle", "")), "eolFrom": ends, "isEol": eol is True,
                        "latest": {"name": str(latest)} if latest else None})  # fmt: skip
        return out
    raise ValueError(f"endoflife.date has no product {slug!r}")


DISTRO_BUILD = re.compile(r"ubuntu|[+~.]deb\d|debian|dfsg|build\d|\.el\d|\.fc\d", re.IGNORECASE)


def distro_build(version: str) -> bool:
    """A package your distribution builds and patches (1.18.0-6ubuntu14.24, 14.25-0ubuntu0.22.04.2):
    its support follows the distribution release, not the upstream end of life. Builds from the
    vendor's own repository (1.30.7-1~noble from nginx.org, 20.20.2-1nodesource1) are not."""
    _, _, revision = version.partition("-")
    return bool(DISTRO_BUILD.search(revision or version))


def _line_of(version: str, lines: list[str]) -> str | None:
    """The release line a version belongs to: the longest line name that is a prefix (1.28.3 → 1.28)."""
    v = upstream(version)
    hits = [n for n in lines if v == n or v.startswith(n + ".")]
    return max(hits, key=len) if hits else None


def _date(value: Any) -> str:
    d = date.fromisoformat(str(value)[:10])
    return f"{d.day} {d.strftime('%b')} {d.year}"


def check_eol(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    item: WatchItem,
    today: date,
    down: set[str] | None = None,
) -> list[tuple[str, list[str]]]:
    """At most one message per item: every line you run that crossed a mark (90, 30, 0 days)."""
    assert item.eol
    lines = eol_lines(client, item.eol, down)
    names = [str(x.get("name", "")) for x in lines if x.get("name")]
    # (line → upstream version → hosts); distro builds are counted apart
    runs: dict[str, dict[str, int | None]] = {}
    distro: set[str] = set()
    for inst in installed(conn, item):
        line = _line_of(inst.version, names)
        if line is None:
            continue
        if distro_build(inst.version):
            distro.add(line)
            continue
        versions = runs.setdefault(line, {})
        old = versions.get(upstream(inst.version))
        versions[upstream(inst.version)] = max(old or 0, inst.hosts or 0) or None  # nginx + nginx-common
    for line in item.eol_cycles:
        runs.setdefault(line, {})
    crossed = []
    for rel in lines:
        name, ends = str(rel.get("name", "")), rel.get("eolFrom")
        if name not in runs or not (ends or rel.get("isEol")):
            continue
        left = (date.fromisoformat(str(ends)[:10]) - today).days if ends else 0  # "eol: true", no date
        threshold = next((t for t in EOL_THRESHOLDS if left <= t), None)
        if threshold is None:
            continue
        done = conn.execute(
            "INSERT OR IGNORE INTO eol_warnings (watch_id, cycle, threshold, sent_at) VALUES (?, ?, ?, ?)",
            (item.id, name, threshold, today.isoformat()),
        ).rowcount
        if done:
            crossed.append((name, ends, left))
    if not crossed:
        return []
    worst = min(left for _, _, left in crossed)
    ctx = {"release.type": None, "release.fixes_open_finding": False, "eol_days": worst,
           "criticality": item.criticality, "exposure": item.exposure}  # fmt: skip
    level, _ = levels(config, ctx)
    channels, _ = routes(config, level, "eol")
    channels = environment(config, channels)  # which lines you run is about your environment
    if not channels:
        return []
    e = html.escape
    ended = [c for c in crossed if c[2] <= 0]
    if len(crossed) == 1:
        name, ends, left = crossed[0]
        when = "has reached its end of support" if left <= 0 else f"reaches end of support in {left} days"
        head = f"⏳ <b>{e(item.name)} {e(name)} {when}</b>"
    elif ended and len(ended) == len(crossed):
        head = f"⏳ <b>{e(item.name)}: {len(crossed)} release lines you run are past end of support</b>"
    else:
        head = f"⏳ <b>{e(item.name)}: {len(crossed)} release lines you run are at or near end of support</b>"
    text = [head, ""]
    for name, ends, left in sorted(crossed, key=lambda c: key(c[0]) or (0,)):
        state = (f"ended {_date(ends)}" if left <= 0 else f"ends {_date(ends)}") if ends else "ended"
        versions = runs[name]
        on = ", ".join(f"{v}" + (f" on {h} host{'s' if h != 1 else ''}" if h else "")
                       for v, h in sorted(versions.items(), key=lambda x: -(x[1] or 0))[:3])  # fmt: skip
        source = on or "listed in eol_cycles"
        text.append(f"• <b>{e(name)}</b> – {state} – {e(source)}")
    supported = [x for x in lines if not x.get("isEol") and not (
        x.get("eolFrom") and date.fromisoformat(str(x["eolFrom"])[:10]) <= today)]  # fmt: skip
    supported.sort(key=lambda x: key(str(x.get("name"))) or (0,), reverse=True)
    if supported:
        top = supported[0]
        latest = (top.get("latest") or {}).get("name")
        until = f", supported until {_date(top['eolFrom'])}" if top.get("eolFrom") else ""
        text.append("")
        details = ", ".join(x for x in (f"latest {latest}" if latest else "", until.lstrip(", ")) if x)
        move = f"⬆️ <b>Move to:</b> {e(str(top.get('name')))}"
        text.append(move + (f" ({e(details)})" if details else ""))
    if distro:
        listed = ", ".join(sorted(distro, key=lambda n: key(n) or (0,)))
        text.append(
            f"<i>Distribution packages ({e(listed)}) are left out: their support follows your OS release.</i>"
        )
    text.append(f'🔗 <a href="https://endoflife.date/{item.eol}">endoflife.date/{item.eol}</a>')
    return [(Outgoing("\n".join(text), level), channels)]


# ---------------------------------------------------------------- the run


def run_releases(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    *,
    force: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Check the items that are due; returns the messages sent."""
    from waldo.notify.channels import SendError
    from waldo.reports import _send

    every = config.sources.release_defaults.interval
    token_secret = config.sources.release_defaults.auth.get("github_token") or next(
        (s.auth.get("github_token") for s in config.sources.sources if s.auth.get("github_token")), None
    )
    token = token_secret.get_secret_value() if token_secret else None
    sent = 0
    down: set[str] = set()
    # the first end-of-life check finds every line that ended long ago at once: one summary message
    eol_seeded = conn.execute("SELECT 1 FROM meta WHERE key = ?", (EOL_SEEDED,)).fetchone() is not None
    first_eol: list[tuple[str, list[str]]] = []
    for item in config.watchlist.items:
        if not item.active or not (item.releases or item.eol):
            continue
        last_key = f"release.last:{item.id}"
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (last_key,)).fetchone()
        if not force and row and now - datetime.fromisoformat(row[0]) < every:
            continue
        messages: list[tuple[str, list[str]]] = []
        failed = False
        # releases and end of life fail apart: endoflife.date being down must not hide a release
        if item.releases:
            try:
                messages += check_item(conn, client, config, item, now, token)
            except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
                failed = True
                error = f"{type(exc).__name__}: {str(exc)[:120]}"
                log.warning("release check failed", item=item.id, error=error)
                # kept for waldo doctor until a check works again (ADR-067)
                conn.execute(UPSERT_META, (f"release.error:{item.id}", f"{now.isoformat()} {error}"))
            else:
                conn.execute("DELETE FROM meta WHERE key = ?", (f"release.error:{item.id}",))
        if item.eol and "eol" not in down:
            try:
                eol_messages = check_eol(conn, client, config, item, now.date(), down)
                if eol_seeded:
                    messages += eol_messages
                else:
                    first_eol += eol_messages
            except httpx.TransportError as exc:
                down.add("eol")  # one warning for the whole run, not one per item
                log.warning("end-of-life data not reachable: EOL checks skipped this run",
                            error=f"{type(exc).__name__}: {str(exc)[:120]}")  # fmt: skip
            except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
                log.warning("eol check failed", item=item.id, error=f"{type(exc).__name__}: {str(exc)[:120]}")
        if failed and not messages:
            continue
        conn.execute(UPSERT_META, (last_key, now.isoformat()))
        for text, channels in messages[:10]:
            for ref in channels:
                try:
                    _send(client, config, ref, text, level=getattr(text, "level", None))
                    sent += 1
                except SendError as exc:
                    log.warning("release message failed", item=item.id, channel=ref, error=str(exc))
                sleep(1.0)
    if not eol_seeded and "eol" not in down and any(i.eol and i.active for i in config.watchlist.items):
        conn.execute(UPSERT_META, (EOL_SEEDED, now.isoformat()))
        if first_eol:
            heads = [text.split("\n", 1)[0].replace("⏳ ", "• ", 1) for text, _ in first_eol]
            title = f"⏳ <b>End of life: {len(heads)} release lines you run</b>"
            note = "<i>From now on one message per line as its date comes near.</i>"
            summary = "\n".join([title, "", *heads[:40], "", note])
            for ref in dict.fromkeys(ref for _, channels in first_eol for ref in channels):
                try:
                    _send(client, config, ref, summary)
                    sent += 1
                except SendError as exc:
                    log.warning("eol summary failed", channel=ref, error=str(exc))
                sleep(1.0)
    return sent


def week_releases(conn: sqlite3.Connection, since: datetime) -> list[tuple[str, str, str]]:
    """(item, version, kind) of releases that went to the weekly report."""
    rows = conn.execute(
        "SELECT watch_id, version, kind, security FROM releases"
        " WHERE sent = 2 AND seen_at >= ?"
        " ORDER BY watch_id, version",
        (since.isoformat(),),
    )
    return [(r[0], r[1], "security" if r[3] else r[2]) for r in rows]
