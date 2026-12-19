"""The long-running ``waldo run`` loop.

Phase 0: the loop takes the single-run lock, migrates the database, writes an audit record
per cycle and sends the heartbeat. Collectors and delivery are plugged into ``cycle()`` in phase 1.
"""

from __future__ import annotations

import json
import signal
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import FrameType

import httpx
from filelock import FileLock, Timeout

from waldo import __version__, heartbeat, power
from waldo.actions import ActionPoller
from waldo.attacks import run_attacks
from waldo.backup import run_backup
from waldo.collect import collect
from waldo.config.loader import ConfigBundle
from waldo.dashboard import run_dashboard, send_dashboard
from waldo.exploits import run_exploits
from waldo.exposure import run_exposure
from waldo.fleet import run_fleet
from waldo.leaks import run_leaks
from waldo.logs import get_logger
from waldo.notify.outbox import run_outbox
from waldo.paths import Paths
from waldo.pipeline import process
from waldo.probes import run_probes
from waldo.releases import run_releases
from waldo.reports import run_weekly_report
from waldo.sbom import run_sbom
from waldo.sources import REGISTRY
from waldo.store import connect, migrate

log = get_logger(__name__)


def make_client() -> httpx.Client:
    return httpx.Client(headers={"User-Agent": f"Waldo/{__version__} (+threat-intel watch)"})


class AlreadyRunningError(RuntimeError):
    pass


@dataclass
class CycleResult:
    started_at: datetime
    sources_active: int
    events: int = 0
    findings: int = 0
    errors: int = 0
    sent: int = 0

    @property
    def summary(self) -> str:
        return (
            f"OK sources={self.sources_active} events={self.events} "
            f"findings={self.findings} sent={self.sent} source_errors={self.errors}"
        )


def stale_sources(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> list[str]:
    """Active sources whose last run failed and whose last success is older than the limit."""
    limit = config.channels.heartbeat.source_stale_after
    active = {s.id for s in config.sources.sources if s.active and not s.is_intermittent}  # ADR-057
    out = []
    for row in conn.execute("SELECT source_id, last_ok_at, last_error_at FROM sources_state"):
        if row["source_id"] not in active or not row["last_error_at"]:
            continue
        ok = datetime.fromisoformat(row["last_ok_at"]) if row["last_ok_at"] else None
        if (ok is None or row["last_error_at"] > row["last_ok_at"]) and (ok is None or now - ok > limit):
            out.append(row["source_id"])
    return sorted(out)


def audit(conn: sqlite3.Connection, action: str, obj: str | None = None, **details: object) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, object, details) VALUES (?, 'waldo', ?, ?, ?)",
        (datetime.now(UTC).isoformat(), action, obj, json.dumps(details, default=str)),
    )


def cycle(
    conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle, data_dir: Path | None = None
) -> CycleResult:
    result = CycleResult(
        started_at=datetime.now(UTC),
        sources_active=sum(1 for s in config.sources.sources if s.active and s.type in REGISTRY),
    )
    run_probes(conn, config, datetime.now(UTC))  # before scoring: new versions are rescored now
    run_attacks(conn, client, datetime.now(UTC), config)  # likewise: newly attacked CVEs
    runs = collect(conn, client, config)
    result.events = sum(r.new + r.updated for r in runs)
    result.errors = sum(1 for r in runs if r.status == "failed")
    processed = process(conn, config)
    result.findings = processed.findings.get("new", 0) + processed.findings.get("escalated", 0)
    exploits = None
    if config.rules.exploits is not None and data_dir is not None:
        exploits = run_exploits(conn, client, config, data_dir, process_again=lambda: process(conn, config))
        if not exploits.seeded and exploits.new_refs:
            log.info("exploit feed", summary=exploits.summary)
    outbox = run_outbox(conn, client, config)
    fleet = run_fleet(conn, client, config, datetime.now(UTC))
    run_exposure(conn, client, config, datetime.now(UTC))
    run_releases(conn, client, config, datetime.now(UTC))
    run_sbom(conn, client, config, datetime.now(UTC))
    run_leaks(conn, client, config, data_dir, datetime.now(UTC))
    weekly = run_weekly_report(conn, client, config, datetime.now(UTC))
    from waldo.patch_tuesday import run_patch_tuesday
    from waldo.store.maintenance import prune

    run_patch_tuesday(conn, client, config, datetime.now(UTC))
    if data_dir is not None:
        page = run_dashboard(conn, config, data_dir, datetime.now(UTC), force=weekly)  # fresh with the report
        if weekly and page is not None:
            send_dashboard(client, config, page)
        run_backup(conn, data_dir, config.rules.backup, datetime.now(UTC))
    prune(conn, config.rules.storage.audit_days, datetime.now(UTC))  # ADR-078
    result.sent = (outbox.sent + (exploits.sent if exploits else 0) + fleet.alerts + len(fleet.digests)
                   + int(weekly))  # fmt: skip
    audit(
        conn, "cycle", None, sources_active=result.sources_active, events=result.events, errors=result.errors,
        findings=result.findings, origin=processed.origin, outbox=outbox.summary,
        exploits=exploits.summary if exploits else None,
        fleet={"alerts": fleet.alerts, "digests": fleet.digests} if config.rules.fleet else None,
    )  # fmt: skip
    return result


class Runner:
    def __init__(self, paths: Paths, config: ConfigBundle, client: httpx.Client | None = None) -> None:
        self.paths = paths
        self.config = config
        self.client = client or make_client()
        self._stop = threading.Event()
        self.paused = threading.Event()  # set while paused on battery; the bot poller waits too

    def stop(self, signum: int | None = None, _frame: FrameType | None = None) -> None:
        log.info("stopping", signal=signum)
        self._stop.set()

    def _heartbeat(self, status: str, message: str) -> None:
        url = self.config.channels.heartbeat.uptime_kuma_push_url
        if url is not None and url.get_secret_value():
            heartbeat.push(self.client, url.get_secret_value(), "up" if status == "up" else "down", message)

    def _battery_pause(self, interval: timedelta) -> bool:
        """While on battery (``power.pause_on_battery``) wait in one-minute steps without cycles.
        Uptime Kuma gets "up, paused" once per interval so it does not report an outage that was
        chosen. Returns True when Waldo is told to stop."""
        if not self.config.rules.power.pause_on_battery or power.on_battery() is not True:
            self.paused.clear()
            return False
        self.paused.set()
        log.info("paused: on battery")
        last_beat = 0.0
        while power.on_battery() is True:
            if time.time() - last_beat >= interval.total_seconds():
                self._heartbeat("up", "paused: on battery")
                last_beat = time.time()
            if self._stop.wait(60):
                return True
        self.paused.clear()
        log.info("resumed: on AC power")
        return False

    def _pause(self, seconds: float) -> bool:
        """Wait for the next cycle by the wall clock, in short steps: on a laptop the monotonic clock
        stops while the machine sleeps, so a plain wait would add the sleep to the interval. After a
        wake-up the next cycle starts within a minute and catches up (sources keep cursors).
        Returns True when Waldo is told to stop."""
        until = time.time() + seconds
        last = time.time()
        while (left := until - time.time()) > 0:
            if self._stop.wait(min(left, 30.0)):
                return True
            now = time.time()
            if now - last > 120:  # the clock jumped: the machine slept
                log.info("resumed after sleep", slept_s=int(now - last))
            last = now
        return self._stop.is_set()

    def _loop(self, conn: sqlite3.Connection, once: bool) -> int:
        work = FileLock(self.paths.work_lock_file)
        with work:
            applied = migrate(conn)
            if applied:
                log.info("migrations applied", migrations=applied)
            audit(conn, "start", None, version=__version__, once=once)
        interval: timedelta = self.config.channels.heartbeat.interval
        if not once:
            # Done / Snooze / Mute buttons are answered within seconds, between cycles too (ADR-037)
            ActionPoller(
                self.paths.db_file, self.config, self._stop, self.paths.data_dir, self.paused
            ).start()
            # the Discord bot's buttons and slash commands, over its gateway (ADR-071)
            from waldo.discord_bot import start_gateways

            start_gateways(self.paths.db_file, self.config, self._stop, self.paths.data_dir, self.paused)
        log.info("waldo started", version=__version__, data_dir=str(self.paths.data_dir),
                 interval_s=int(interval.total_seconds()))  # fmt: skip
        while True:
            if not once and self._battery_pause(interval):
                break
            try:
                # commands (waldo collect, digest --send …) wait for the cycle and run between cycles
                with work:
                    result = cycle(conn, self.client, self.config, self.paths.data_dir)
                log.info(
                    "cycle done", sources=result.sources_active, events=result.events,
                    findings=result.findings, sent=result.sent, errors=result.errors,
                )  # fmt: skip
                stale = stale_sources(conn, self.config, datetime.now(UTC))
                if stale:
                    limit = self.config.channels.heartbeat.source_stale_after
                    self._heartbeat("down", f"sources failing for over {limit}: {', '.join(stale)}")
                else:
                    self._heartbeat("up", result.summary)
            except Exception as exc:
                log.exception("cycle failed")
                audit(conn, "cycle_failed", None, error=repr(exc))
                self._heartbeat("down", f"cycle failed: {type(exc).__name__}")
            if once or self._pause(interval.total_seconds()):
                break
        with work:
            audit(conn, "stop", None)
        return 0

    def run(self, once: bool = False) -> int:
        self.paths.data_dir.mkdir(parents=True, exist_ok=True)
        lock = FileLock(self.paths.lock_file)
        try:
            lock.acquire(timeout=0)
        except Timeout:
            raise AlreadyRunningError(f"another Waldo process holds {self.paths.lock_file}") from None
        try:
            if not once:
                signal.signal(signal.SIGTERM, self.stop)
                signal.signal(signal.SIGINT, self.stop)
            conn = connect(self.paths.db_file)
            try:
                return self._loop(conn, once)
            finally:
                conn.close()
        finally:
            lock.release()
