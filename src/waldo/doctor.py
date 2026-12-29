"""``waldo doctor``: what breaks quietly (ADR-040).

The heartbeat tells you when a cycle fails. These checks find what keeps working until one day it
does not, or works while saying nothing:

* secrets: the env file readable by others; GitHub and NVD keys rejected or close to their limit;
* channels: the Telegram bot token, its chat and topics, a webhook that would stop the buttons;
  Discord webhooks that were deleted;
* the Wazuh indexer: login, read access to each index, the server certificate's expiry;
* sources: active sources with no new item for weeks although they run fine;
* the service: running or not, the last cycle, the database, logs and backups on disk.

Nothing is changed and nothing is sent: Telegram and Discord are only asked about themselves
(getMe, getChat, GET on the webhook), never posted to. Each check is OK, WARN or FAIL;
``waldo doctor`` exits 1 when any check fails.
"""

from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
from waldo.config.schema import Source as SourceConfig
from waldo.notify.channels import SendError, telegram_call
from waldo.power import on_battery
from waldo.sources.http import FetchError
from waldo.tunnel import for_source

Status = Literal["ok", "warn", "fail"]
QUIET_DAYS = {"vuln": 7, "advisory": 45, "news": 21, "intel": 30, "release": 120}


@dataclass
class Check:
    area: str
    status: Status
    text: str


def _age(stamp: str | None, now: datetime) -> timedelta | None:
    return now - datetime.fromisoformat(stamp) if stamp else None


def _days(delta: timedelta) -> str:
    if delta.days >= 1:
        return f"{delta.days} days"
    if delta >= timedelta(hours=1):
        return f"{int(delta.total_seconds() // 3600)} h"
    return f"{int(delta.total_seconds() // 60)} min"  # "0 h ago" hid a cycle 20 min late


# ---------------------------------------------------------------- local


def check_env_file(env_file: Path | None) -> list[Check]:
    if env_file is None or not env_file.exists():
        return [Check("secrets", "warn", "no env file given: secrets come from the environment")]
    mode = stat.S_IMODE(env_file.stat().st_mode)
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        return [
            Check("secrets", "fail", f"{env_file} is readable by others ({mode:o}): chmod 600 {env_file}")
        ]
    return [Check("secrets", "ok", f"{env_file.name} is private ({mode:o})")]


def check_storage(data_dir: Path, log_dir: Path | None) -> list[Check]:
    out = []
    db = data_dir / "waldo.db"
    if db.exists():
        size = sum(p.stat().st_size for p in data_dir.glob("waldo.db*"))
        out.append(Check("storage", "ok", f"database {size / 2**20:.0f} MB"))
    free = shutil.disk_usage(data_dir if data_dir.exists() else data_dir.parent).free
    status: Status = "fail" if free < 1 * 2**30 else "warn" if free < 5 * 2**30 else "ok"
    out.append(Check("storage", status, f"{free / 2**30:.1f} GB free on the data disk"))
    backups = data_dir / "backups"
    if backups.exists():
        files = sorted(backups.glob("waldo-*.db.gz"))
        size = sum(f.stat().st_size for f in files)
        newest = datetime.fromtimestamp(files[-1].stat().st_mtime, UTC) if files else None
        age = datetime.now(UTC) - newest if newest else None
        status = "ok" if age is not None and age < timedelta(days=2) else "warn"
        when = f"newest {_days(age)} old" if age is not None else "none yet"
        out.append(Check("storage", status, f"{len(files)} backups, {size / 2**20:.0f} MB, {when}"))
    else:
        out.append(Check("storage", "warn", "no backups yet (rules.yaml → backup, ADR-041)"))
    if log_dir is not None and log_dir.exists():
        size = sum(p.stat().st_size for p in log_dir.glob("*"))
        out.append(Check("storage", "ok" if size < 200 * 2**20 else "warn", f"logs {size / 2**20:.0f} MB"))
    return out


def check_database(conn: sqlite3.Connection, db: Path) -> list[Check]:
    """Suggest ``waldo db compact`` when payloads are uncompressed or many pages are free (ADR-078)."""
    from waldo.store.maintenance import stats

    info = stats(conn, db)
    if not info.worth_compacting:
        return []
    parts = []
    if info.text_payloads:
        parts.append(f"{info.text_payloads} payloads not compressed")
    if info.oversized:
        parts.append(f"{info.oversized} threats with oversized aliases")
    if info.free_bytes:
        parts.append(f"{info.free_bytes / 2**20:.0f} MB free pages")
    return [Check("storage", "warn", f"{', '.join(parts)}: waldo db compact --yes")]


def check_service_file(differences: list[str] | None) -> list[Check]:
    """``differences`` from ``waldo.service.drift``; None when no service file is installed."""
    if differences is None:
        return []
    if not differences:
        return [Check("service", "ok", "the service file uses this config, data folder and env file")]
    out = [Check("service", "fail", f"service file is out of date – {d}") for d in differences]
    out.append(Check("service", "fail", "rewrite it with: waldo service install --load"))
    return out


def check_cycles(
    conn: sqlite3.Connection, now: datetime, interval: timedelta, *, paused: bool = False
) -> list[Check]:
    last = conn.execute("SELECT max(ts) FROM audit_log WHERE action = 'cycle'").fetchone()[0]
    failed = conn.execute("SELECT max(ts) FROM audit_log WHERE action = 'cycle_failed'").fetchone()[0]
    out = []
    age = _age(last, now)
    if age is None:
        out.append(Check("service", "warn", "no cycle has run yet"))
    else:
        status: Status = "ok" if age < interval * 3 else ("warn" if paused else "fail")
        note = " (paused: on battery)" if paused and status != "ok" else ""
        out.append(Check("service", status, f"last cycle {_days(age)} ago{note}"))
    if failed and (last is None or failed > last):
        out.append(Check("service", "fail", f"the last cycle failed ({failed[:16]}): see the log"))
    return out


def service_state(kind: str, text: str) -> tuple[str | None, int | None]:
    """(state, last exit code) from ``launchctl print`` or ``systemctl --user status``."""
    import re

    if kind == "launchd":
        state = re.search(r"^\tstate = (.+)$", text, re.MULTILINE)  # the job's own, not its endpoints'
        code = re.search(r"^\tlast exit code = (-?\d+)", text, re.MULTILINE)
        return (state[1].strip() if state else None), (int(code[1]) if code else None)
    active = re.search(r"Active: (\w+) \(([^)]+)\)", text)
    status = re.search(r"status=(\d+)", text)
    return (f"{active[1]} ({active[2]})" if active else None), (int(status[1]) if status else None)


def check_service(run: Callable[[list[str]], tuple[int, str]] | None = None) -> list[Check]:
    """Loaded is not enough: a service that exits at start is loaded too and launchd retries it
    forever (ADR-059). Running, or the exit code it keeps failing with."""
    from waldo.service import in_container, kind_for_platform, status_command

    if in_container():
        return [Check("service", "ok", "runs in a container: docker compose keeps it up")]
    try:
        kind = kind_for_platform()
        command = status_command(kind)
    except RuntimeError as exc:
        return [Check("service", "warn", str(exc))]

    def default(cmd: list[str]) -> tuple[int, str]:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)  # noqa: S603
        return done.returncode, done.stdout

    code, text = (run or default)(command)
    state, exit_code = service_state(kind, text)
    if kind == "launchd" and code != 0:
        return [Check("service", "warn", "the service is not running (waldo service start)")]
    if state is not None and (state == "running" or state.startswith("active (running)")):
        return [Check("service", "ok", "the service is running")]
    if kind != "launchd" and (state is None or state.startswith("inactive")):
        return [Check("service", "warn", "the service is not running (waldo service start)")]
    if exit_code:
        return [Check("service", "fail", f"the service is not running ({state}) and exits with code "
                      f"{exit_code}: see waldo.stderr.log or the journal")]  # fmt: skip
    return [Check("service", "warn", f"the service is loaded but not running ({state})")]


def check_sources(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[Check]:
    """Sources that run fine but bring nothing new for a long time: a moved feed, a changed page."""
    out = []
    newest = dict(
        conn.execute("SELECT source_id, max(collected_at) FROM events GROUP BY source_id").fetchall()
    )
    state = {r["source_id"]: r for r in conn.execute("SELECT * FROM sources_state")}
    for source in config.sources.sources:
        if not source.active or source.type in ("epss", "wazuh") or source.role in ("enrich", "fleet"):
            continue
        row = state.get(source.id)
        if row is None or not row["last_ok_at"]:
            continue  # never ran: the heartbeat and the weekly report show it
        limit = timedelta(days=QUIET_DAYS.get(source.kind, 30))
        age = _age(newest.get(source.id), now)
        if age is None or age > limit:
            since = f"for {_days(age)}" if age else "ever"
            out.append(
                Check("sources", "warn", f"{source.id}: runs fine but nothing new {since} – check its URL")
            )
    if not out:
        out.append(Check("sources", "ok", "every active source brought something recently"))
    return out


def check_releases(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[Check]:
    """Release watch (ADR-067): when each product was last looked at, and which checks fail."""
    items = [i for i in config.watchlist.items if i.active and i.releases]
    if not items:
        return []
    every = config.sources.release_defaults.interval
    out: list[Check] = []
    never, late = [], []
    newest: datetime | None = None
    for item in items:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (f"release.last:{item.id}",)).fetchone()
        if not row:
            never.append(item.id)
            continue
        last = datetime.fromisoformat(row[0])
        newest = max(newest, last) if newest else last
        if now - last > every * 3:
            late.append(f"{item.id} ({_days(now - last)})")
    for row in conn.execute("SELECT key, value FROM meta WHERE key LIKE 'release.error:%' ORDER BY key"):
        when, _, error = str(row[1]).partition(" ")
        out.append(Check("releases", "warn", f"{row[0].split(':', 1)[1]}: {error} (since {when[:16]})"))
    if late:
        out.append(
            Check("releases", "fail", f"not checked for over {_days(every * 3)}: {', '.join(late[:8])}")
        )
    if never:
        out.append(Check("releases", "warn", f"never checked yet: {', '.join(never[:8])}"))
    if not out:
        ago = f", last {_days(now - newest)} ago" if newest else ""
        out.append(Check("releases", "ok", f"{len(items)} products watched for releases{ago}"))
    return out


def check_probes(conn: sqlite3.Connection) -> list[Check]:
    out = []
    for row in conn.execute("SELECT watch_id, version, error FROM item_probes ORDER BY watch_id"):
        if row["error"]:
            last = f"; last known {row['version']}" if row["version"] else ""
            out.append(Check("probes", "warn", f"{row['watch_id']}: {row['error']}{last}"))
        else:
            out.append(Check("probes", "ok", f"{row['watch_id']}: {row['version']}"))
    return out


def check_leaks(conn: sqlite3.Connection, config: ConfigBundle) -> list[Check]:
    from waldo.leaks import github_token, gitleaks_path

    rules = config.rules.leaks
    if rules is None:
        return []
    out = []
    if rules.github and not github_token(config):
        out.append(Check("leaks", "fail", "GitHub code search needs GITHUB_TOKEN"))
    if rules.gitlab is not None:
        if gitleaks_path() is None:
            out.append(Check("leaks", "fail", "leaks.gitlab needs gitleaks (brew install gitleaks)"))
        if not os.environ.get(rules.gitlab.token_env):
            out.append(Check("leaks", "fail", f"leaks.gitlab: {rules.gitlab.token_env} is not set in .env"))
        failed = conn.execute(
            "SELECT count(*) FROM leak_targets WHERE provider = 'gitlab'"
            " AND error IS NOT NULL AND error NOT LIKE 'skipped:%'"
        ).fetchone()[0]
        if failed:
            out.append(
                Check("leaks", "warn", f"{failed} GitLab projects failed to scan: waldo leaks run gitlab")
            )
    if not rules.channels:
        out.append(Check("leaks", "ok", "results go to the terminal only (leaks.channels is empty)"))
    if not out:
        n = conn.execute(
            "SELECT count(*) FROM leak_hits WHERE status != 'dismissed' AND kind != 'mention'"
        ).fetchone()[0]
        out.append(Check("leaks", "ok", f"{n} open secret or exposure findings (waldo leaks)"))
    return out


def check_sbom(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[Check]:
    from waldo.sbom import sbom_dir, source_label, summary, syft_path

    rules = config.rules.sbom
    if rules is None:
        return []
    out = []
    if rules.images and syft_path() is None:
        out.append(Check("sbom", "fail", "sbom.images is set but syft is not installed (brew install syft)"))
    info = summary(conn, rules, now)
    for source, error in info.failed:
        out.append(Check("sbom", "warn", f"{source_label(source)}: {error}"))
    for source in info.stale:
        out.append(
            Check("sbom", "warn", f"{source_label(source)}: older than {_days(rules.max_age)}, regenerate it")
        )
    if info.documents == 0:
        out.append(Check("sbom", "warn", f"no SBOMs yet (folder {sbom_dir(config, rules)}, urls, images)"))
    elif not out:
        out.append(Check("sbom", "ok", f"{info.documents} SBOMs, {info.components} components,"
                                       f" {info.vulnerable} with known vulnerabilities"))  # fmt: skip
    return out


# ---------------------------------------------------------------- remote


def check_github(client: httpx.Client, token: str | None) -> list[Check]:
    if not token:
        return [Check("secrets", "warn", "GITHUB_TOKEN not set: 60 requests per hour")]
    try:
        r = client.get("https://api.github.com/rate_limit", headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        return [Check("secrets", "warn", f"GitHub not reachable: {type(exc).__name__}")]
    if r.status_code == 401:
        return [Check("secrets", "fail", "GITHUB_TOKEN is rejected (expired or revoked)")]
    try:
        data = r.json()
    except ValueError:
        data = None
    if r.status_code != 200 or not isinstance(data, dict):
        return [
            Check("secrets", "warn", f"GitHub rate_limit answered HTTP {r.status_code}, not the usual JSON")
        ]
    core = (data.get("resources") or {}).get("core") or {}
    expires = r.headers.get("github-authentication-token-expiration")
    out = [
        Check(
            "secrets",
            "ok",
            f"GITHUB_TOKEN works ({core.get('remaining', '?')}/{core.get('limit', '?')} left)",
        )
    ]
    if expires:
        when = datetime.strptime(expires[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        left = when - datetime.now(UTC)
        status: Status = "fail" if left < timedelta(days=3) else "warn" if left < timedelta(days=14) else "ok"
        out.append(Check("secrets", status, f"GITHUB_TOKEN expires in {_days(left)}"))
    return out


def check_nvd(client: httpx.Client, key: str | None) -> list[Check]:
    if not key:
        return [Check("secrets", "warn", "NVD_API_KEY not set: NVD runs 10 times slower")]
    try:
        r = client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"resultsPerPage": 1},
                       headers={"apiKey": key})  # fmt: skip
    except httpx.HTTPError as exc:
        return [Check("secrets", "warn", f"NVD not reachable: {type(exc).__name__}")]
    if r.status_code == 200:
        return [Check("secrets", "ok", "NVD_API_KEY works")]
    reason = r.headers.get("message", f"HTTP {r.status_code}")[:120]
    return [Check("secrets", "fail", f"NVD_API_KEY: {reason}")]


def check_telegram(client: httpx.Client, channel: TelegramChannel) -> list[Check]:
    token = channel.bot_token.get_secret_value()
    area = f"telegram {channel.id}"
    try:
        me = telegram_call(client, token, "getMe", {})
        hook = telegram_call(client, token, "getWebhookInfo", {})
        chat = telegram_call(client, token, "getChat", {"chat_id": channel.chat_id})
    except SendError as exc:
        return [Check(area, "fail", str(exc))]
    out = [Check(area, "ok", f"bot @{me.get('username')} in {chat.get('title', channel.chat_id)}")]
    if hook.get("url") and channel.actions:
        out.append(Check(area, "fail", "the bot has a webhook: the Done / Snooze / Mute buttons cannot work"))
    if hook.get("pending_update_count", 0) > 100:
        out.append(
            Check(area, "warn", f"{hook['pending_update_count']} updates waiting: is the service running?")
        )
    bad = [t for t, v in channel.topics.items() if v and not v.lstrip("-").isdigit()]
    if bad:
        out.append(Check(area, "fail", f"topics without a numeric id: {', '.join(bad)}"))
    return out


def check_discord_bot(client: httpx.Client, channel: DiscordChannel) -> list[Check]:
    """The bot's token works and it can see its channel (ADR-071)."""
    from waldo.notify.channels import DISCORD_API, discord_bot_headers

    area = f"discord {channel.id}"
    assert channel.bot_token is not None
    headers = discord_bot_headers(channel.bot_token.get_secret_value())
    try:
        me = client.get(f"{DISCORD_API}/users/@me", headers=headers)
        if me.status_code == 401:
            return [Check(area, "fail", "the bot token is wrong or was reset")]
        r = client.get(f"{DISCORD_API}/channels/{channel.channel_id}", headers=headers)
    except httpx.HTTPError as exc:
        return [Check(area, "warn", f"not reachable: {type(exc).__name__}")]
    if r.status_code in (403, 404):
        return [Check(area, "fail", "the bot cannot see this channel: invite it, or give it View Channel")]
    if r.status_code != 200:
        return [Check(area, "warn", f"HTTP {r.status_code}")]
    bot = me.json().get("username", "?") if me.status_code == 200 else "?"
    roles = (
        "buttons and commands for one role"
        if channel.actions_role_id
        else "no buttons (actions_role_id unset)"
    )
    return [Check(area, "ok", f"bot {bot} in #{r.json().get('name', '?')}; {roles}")]


def check_discord(client: httpx.Client, channel: DiscordChannel) -> list[Check]:
    if channel.uses_bot:
        return check_discord_bot(client, channel)
    area = f"discord {channel.id}"
    try:
        r = client.get(channel.webhook)  # GET only describes the webhook
    except httpx.HTTPError as exc:
        return [Check(area, "warn", f"not reachable: {type(exc).__name__}")]
    if r.status_code == 200:
        return [Check(area, "ok", f"webhook to #{r.json().get('name', '?')}")]
    if r.status_code in (401, 404):
        return [Check(area, "fail", "the webhook was deleted or its token changed")]
    return [Check(area, "warn", f"HTTP {r.status_code}")]


def check_google_chat(channel: GoogleChatChannel) -> list[Check]:
    """Only the shape of the webhook URL: Chat has no read-only call for a webhook (ADR-079)."""
    url = urlparse(channel.webhook)
    name = f"google_chat {channel.id}"
    if url.scheme != "https" or url.hostname != "chat.googleapis.com" or "/spaces/" not in url.path:
        return [
            Check(
                name,
                "fail",
                "webhook_url is not a Google Chat webhook (https://chat.googleapis.com/v1/spaces/…)",
            )
        ]
    if "key=" not in url.query or "token=" not in url.query:
        return [Check(name, "fail", "webhook_url lacks key= or token=: copy the whole URL from the space")]
    return [Check(name, "ok", "webhook URL looks right (not posted to: waldo test-notify sends a sample)")]


def check_email(channel: EmailChannel) -> list[Check]:
    """Connect, STARTTLS/TLS and log in – then quit without sending."""
    import smtplib

    area = f"email {channel.id}"
    smtp = channel.smtp
    context = ssl.create_default_context()
    try:
        if smtp.tls == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=10, context=context)
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=10)
        with server:
            if smtp.tls == "starttls":
                server.starttls(context=context)
            if smtp.user and smtp.password:
                server.login(smtp.user, smtp.password.get_secret_value())
    except smtplib.SMTPAuthenticationError:
        return [Check(area, "fail", "login rejected")]
    except (smtplib.SMTPException, OSError) as exc:
        return [Check(area, "fail", f"{smtp.host}:{smtp.port}: {type(exc).__name__}")]
    return [Check(area, "ok", f"{smtp.host}:{smtp.port} accepts the login ({smtp.tls})")]


def cert_days_left(url: str, ca_file: str | None, verify: bool) -> int | None:
    """Days until the server certificate expires (read even when it does not verify)."""
    parsed = urlparse(url)
    host, port = parsed.hostname or "", parsed.port or 443
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # we only read the date; trust is checked by the source itself
    with socket.create_connection((host, port), timeout=5) as raw, context.wrap_socket(raw) as tls:
        der = tls.getpeercert(binary_form=True)
    if der is None:
        return None
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".pem") as pem:
        pem.write(ssl.DER_cert_to_PEM_cert(der))
        pem.flush()
        try:
            decoded = ssl._ssl._test_decode_cert(pem.name)  # type: ignore[attr-defined]
        except (ssl.SSLError, AttributeError):
            return None
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(decoded["notAfter"]), UTC)
    return (expires - datetime.now(UTC)).days


def _unreachable(conn: sqlite3.Connection, source: Any, area: str, text: str) -> Check:
    """An intermittent source (tunnel, VPN) that is down now: a warning with the age of its data,
    a failure only when its data is older than a week (ADR-057)."""
    if not source.is_intermittent:
        return Check(area, "fail", text)
    row = conn.execute("SELECT last_ok_at FROM sources_state WHERE source_id = ?", (source.id,)).fetchone()
    if not row or not row[0]:
        return Check(area, "warn", f"{text}; no data yet (tunnel or VPN down?)")
    age = datetime.now(UTC) - datetime.fromisoformat(row[0])
    hours = int(age.total_seconds() // 3600)
    status: Status = "fail" if age > timedelta(days=7) else "warn"
    return Check(area, status, f"{text}; last data {hours} h ago (tunnel or VPN down?)")


def check_wazuh(conn: sqlite3.Connection, config: ConfigBundle) -> list[Check]:
    out: list[Check] = []
    for source in config.sources.sources:
        if source.type != "wazuh" or not source.active:
            continue
        base = str(source.urls[0]).rstrip("/")
        area = f"wazuh {source.id}"
        try:
            with for_source(source) as opened:
                if opened and source.tunnel is not None:
                    out.append(Check(area, "ok", f"ssh tunnel via {source.tunnel.ssh_host} opens"))
                out += _wazuh_checks(conn, source, base, area)
        except FetchError as exc:
            out.append(_unreachable(conn, source, area, str(exc)))
    return out


def _wazuh_checks(conn: sqlite3.Connection, source: SourceConfig, base: str, area: str) -> list[Check]:
    from waldo.sources.wazuh import PACKAGES, SYSTEM, VULNS, WazuhSource

    out: list[Check] = []
    try:
        days = cert_days_left(base, source.ca_file, source.verify_tls)
        if days is not None:
            status: Status = "fail" if days < 7 else "warn" if days < 30 else "ok"
            out.append(Check(area, status, f"indexer certificate expires in {days} days"))
    except OSError as exc:
        return [_unreachable(conn, source, area, f"indexer not reachable at {base}: {type(exc).__name__}")]
    try:
        with WazuhSource(source)._client() as client:
            for index, needed in ((VULNS, True), (SYSTEM, False), (PACKAGES, False)):
                r = client.get(f"{base}/{index}/_count")
                if r.status_code == 200:
                    out.append(Check(area, "ok", f"{index}: {r.json().get('count', '?')} documents"))
                elif r.status_code in (401, 403):
                    what = "required" if needed else "optional, a feature is off"
                    out.append(Check(area, "fail" if needed else "warn", f"{index}: no read access ({what})"))
                else:
                    out.append(Check(area, "warn", f"{index}: HTTP {r.status_code}"))
    except (httpx.HTTPError, ValueError) as exc:
        out.append(_unreachable(conn, source, area, f"{type(exc).__name__}: {str(exc)[:120]}"))
    return out


# ---------------------------------------------------------------- all of it


def run_checks(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    data_dir: Path,
    env_file: Path | None,
    log_dir: Path | None,
    *,
    remote: bool = True,
    service_drift: list[str] | None = None,
) -> list[Check]:
    now = datetime.now(UTC)
    checks = check_env_file(env_file) + check_storage(data_dir, log_dir) + check_service()
    checks += check_service_file(service_drift)
    paused = config.rules.power.pause_on_battery and on_battery() is True
    if paused:
        checks.append(Check("service", "ok", "paused: on battery (power.pause_on_battery)"))
    checks += check_database(conn, data_dir / "waldo.db")
    checks += check_cycles(conn, now, config.channels.heartbeat.interval, paused=paused)
    checks += check_sources(conn, config, now)
    checks += check_releases(conn, config, now)
    checks += check_probes(conn)
    checks += check_sbom(conn, config, now)
    checks += check_leaks(conn, config)
    if not remote:
        return checks
    github = next(
        (s.auth.get("github_token") for s in config.sources.sources if s.auth.get("github_token")), None
    )
    checks += check_github(client, github.get_secret_value() if github else os.environ.get("GITHUB_TOKEN"))
    nvd = next((s.auth.get("api_key") for s in config.sources.sources if s.type == "nvd"), None)
    checks += check_nvd(client, nvd.get_secret_value() if nvd else None)
    seen_tokens: set[str] = set()
    from waldo.notify.channels import not_configured

    for channel in config.channels.channels:
        missing = not_configured(channel) if channel.active else None
        if missing and channel.type != "apprise":
            # an active channel that cannot send: its messages are dropped silently otherwise
            checks.append(Check(f"{channel.type} {channel.id}", "warn", f"{missing}: nothing is sent here"))
            continue
        if isinstance(channel, TelegramChannel) and channel.bot_token.get_secret_value():
            if channel.bot_token.get_secret_value() + channel.chat_id not in seen_tokens:
                seen_tokens.add(channel.bot_token.get_secret_value() + channel.chat_id)
                checks += check_telegram(client, channel)
        elif isinstance(channel, DiscordChannel) and (channel.uses_bot or channel.webhook):
            checks += check_discord(client, channel)
        elif isinstance(channel, EmailChannel) and channel.active and channel.smtp.host:
            checks += check_email(channel)
        elif isinstance(channel, GoogleChatChannel) and channel.active and channel.webhook:
            checks += check_google_chat(channel)
    checks += check_wazuh(conn, config)
    return checks
