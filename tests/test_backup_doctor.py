"""Backups (ADR-041) and waldo doctor (ADR-040)."""

from __future__ import annotations

import gzip
import sqlite3
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx

from waldo.backup import prune, run_backup
from waldo.config.schema import BackupRules, DiscordChannel, TelegramChannel
from waldo.doctor import check_discord, check_env_file, check_telegram
from waldo.store import connect, migrate


def test_daily_backup_is_a_real_database(tmp_path: Path) -> None:
    conn = connect(tmp_path / "waldo.db")
    migrate(conn)
    now = datetime(2026, 12, 14, 7, tzinfo=UTC)
    report = run_backup(conn, tmp_path, BackupRules(), now)
    assert report.made is not None and report.made.name == "waldo-2026-12-14.db.gz"
    assert oct(report.made.stat().st_mode)[-3:] == "600"
    restored = tmp_path / "restored.db"
    restored.write_bytes(gzip.decompress(report.made.read_bytes()))
    assert sqlite3.connect(restored).execute("SELECT count(*) FROM meta").fetchone()[0] >= 0
    assert run_backup(conn, tmp_path, BackupRules(), now + timedelta(hours=3)).made is None  # once a day
    assert run_backup(conn, tmp_path, BackupRules(enabled=False), now + timedelta(days=1)).made is None


def test_prune_keeps_days_mondays_and_the_budget(tmp_path: Path) -> None:
    start = date(2026, 10, 1)
    for n in range(60):
        (tmp_path / f"waldo-{start + timedelta(days=n)}.db.gz").write_bytes(b"x" * 1000)
    today = start + timedelta(days=59)
    prune(tmp_path, BackupRules(keep_daily=7, keep_weekly=4), today)
    days = sorted(date.fromisoformat(p.name[6:16]) for p in tmp_path.glob("waldo-*.db.gz"))
    assert days[-7:] == [today - timedelta(days=n) for n in range(6, -1, -1)]
    assert len(days) <= 11 and all(d.weekday() == 0 for d in days[:-7])
    (tmp_path / "waldo-2026-12-01.db.gz").write_bytes(b"x" * (11 * 2**20))  # over a 10 MB budget
    prune(tmp_path, BackupRules(max_mb=10), date(2026, 12, 1))
    assert [p.name for p in tmp_path.glob("waldo-*.db.gz")] == ["waldo-2026-12-01.db.gz"]  # the newest stays


def test_env_file_permissions(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("X=1")
    env.chmod(0o644)
    assert check_env_file(env)[0].status == "fail"
    env.chmod(0o600)
    assert check_env_file(env)[0].status == "ok"


def test_telegram_webhook_blocks_buttons() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        result = {"getMe": {"username": "waldo_bot"}, "getWebhookInfo": {"url": "https://x"},
                  "getChat": {"title": "Security"}}[method]  # fmt: skip
        return httpx.Response(200, json={"ok": True, "result": result})

    channel = TelegramChannel(id="tg", type="telegram", bot_token="1:x", chat_id="-1", topics={"a": "${X}"})  # type: ignore[arg-type]
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        checks = check_telegram(client, channel)
    assert checks[0].text == "bot @waldo_bot in Security"
    assert [c.status for c in checks[1:]] == ["fail", "fail"]  # the webhook, the topic id


def test_deleted_discord_webhook() -> None:
    channel = DiscordChannel(id="d", type="discord", webhook_url="https://discord.com/api/webhooks/1/x",  # type: ignore[arg-type]
                             allowed_mentions="none")  # fmt: skip
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as client:
        assert check_discord(client, channel)[0].status == "fail"
    with httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"name": "cve"}))
    ) as client:
        assert check_discord(client, channel)[0].text == "webhook to #cve"
