"""Database backups (ADR-041): one compressed copy a day, kept within a size budget.

The service makes the copy in its first cycle of each day, with SQLite's online backup API (a
consistent copy while Waldo keeps running), then gzip: ``<data dir>/backups/waldo-YYYY-MM-DD.db.gz``,
mode 0600. Kept: the last ``keep_daily`` days, plus the Monday copies of the last ``keep_weekly``
weeks; the oldest copies also go once the folder is over ``max_mb``. The newest copy always stays.

Restore: stop the service, ``gunzip -c waldo-….db.gz > waldo.db`` in the data directory (remove
``waldo.db-wal`` and ``waldo.db-shm`` first), start the service.
"""

from __future__ import annotations

import gzip
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from waldo.config.schema import BackupRules
from waldo.logs import get_logger

log = get_logger(__name__)

LAST_KEY = "backup.last"
PREFIX = "waldo-"
SUFFIX = ".db.gz"


@dataclass
class BackupReport:
    made: Path | None = None
    removed: list[str] = field(default_factory=list)


def _day(path: Path) -> date | None:
    try:
        return date.fromisoformat(path.name.removeprefix(PREFIX).removesuffix(SUFFIX))
    except ValueError:
        return None


def make_backup(conn: sqlite3.Connection, folder: Path, today: date) -> Path:
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / f"{PREFIX}{today.isoformat()}{SUFFIX}"
    raw = folder / f".{target.name}.tmp"
    copy = sqlite3.connect(raw)
    try:
        conn.backup(copy)
    finally:
        copy.close()
    packed = folder / f".{target.name}.gz.tmp"
    with raw.open("rb") as src, gzip.open(packed, "wb", compresslevel=6) as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    raw.unlink()
    packed.chmod(0o600)
    packed.replace(target)
    return target


def prune(folder: Path, rules: BackupRules, today: date) -> list[str]:
    files = sorted((p for p in folder.glob(f"{PREFIX}*{SUFFIX}") if _day(p)), key=lambda p: _day(p) or today)
    if not files:
        return []
    keep: set[Path] = set(files[-rules.keep_daily :]) if rules.keep_daily else set()
    mondays = [p for p in files if (_day(p) or today).weekday() == 0]
    keep |= set(mondays[-rules.keep_weekly :]) if rules.keep_weekly else set()
    keep.add(files[-1])
    removed = []
    for p in files:
        if p not in keep:
            p.unlink()
            removed.append(p.name)
    kept = [p for p in files if p in keep]
    while len(kept) > 1 and sum(p.stat().st_size for p in kept) > rules.max_mb * 2**20:
        oldest = kept.pop(0)
        oldest.unlink()
        removed.append(oldest.name)
    return removed


def run_backup(conn: sqlite3.Connection, data_dir: Path, rules: BackupRules, now: datetime, *,
               force: bool = False) -> BackupReport:  # fmt: skip
    """Once a day (or now with force): a copy, then pruning."""
    report = BackupReport()
    if not rules.enabled and not force:
        return report
    today = now.date()
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    if not force and last is not None and last[0] >= today.isoformat():
        return report
    folder = Path(rules.dir).expanduser() if rules.dir else data_dir / "backups"
    try:
        report.made = make_backup(conn, folder, today)
        report.removed = prune(folder, rules, today)
    except OSError as exc:
        log.warning("backup failed", error=str(exc))
        return report
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (LAST_KEY, today.isoformat()),
    )
    log.info("backup made", file=report.made.name, size_mb=round(report.made.stat().st_size / 2**20, 1),
             removed=len(report.removed))  # fmt: skip
    return report
