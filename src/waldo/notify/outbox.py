"""Outbox: route findings to channels, then deliver with retries (ARCHITECTURE §7).

- Only ``live`` findings in state ``new`` / ``updated`` are routed (seed and rematch are history).
- Routes come from ``rules.yaml``; a watch item's ``channels`` replaces the route's channels.
- ``batch`` items (Chrome, the kernel) go to the digest unless the threat is exploited.
- Quiet hours delay instant messages below the allowed levels until the window ends.
- One notification per (finding, channel, mode, level): retries never duplicate, an escalation to a
  higher level is a new message, sent as a reply to the earlier one where the channel supports it.
- Digest notifications wait here until the ``schedule.digest`` time; ``notify.digest`` sends them.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from datetime import time as dtime
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx

from waldo.actions import action_row, muted
from waldo.audience import is_private
from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, QuietHours, TelegramChannel
from waldo.core.models import Level
from waldo.logs import get_logger
from waldo.notify.channels import SendError, not_configured, send_discord, send_telegram, send_text
from waldo.notify.digest import deliver_digests
from waldo.notify.message import Message, build_message
from waldo.notify.render import (
    discord_group_payload,
    discord_payload,
    telegram_group_payload,
    telegram_payload,
    telegram_text,
)

log = get_logger(__name__)
STALE_INSTANT = timedelta(hours=48)  # an instant message older than this is not sent

BACKOFF = [timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=30), timedelta(hours=2)]
MAX_ATTEMPTS = 5
MAX_INSTANT_PER_CYCLE = 20  # a flood guard; the rest stays pending for the next cycle
SEND_GAP = {"telegram": 1.1, "discord": 0.6}  # seconds between messages to stay under API limits


@dataclass(frozen=True)
class Planned:
    finding_id: int
    threat_key: str
    channel_ref: str
    mode: str
    level: Level
    next_attempt_at: datetime | None

    @property
    def idempotency_key(self) -> str:
        return f"{self.finding_id}:{self.channel_ref}:{self.mode}:{int(self.level)}"


@dataclass
class OutboxReport:
    planned: int = 0
    queued: int = 0
    sent: int = 0
    failed: int = 0
    retrying: int = 0
    deferred: int = 0
    digests: int = 0
    skipped_channels: dict[str, str] = field(default_factory=dict)
    files: list[Path] = field(default_factory=list)

    @property
    def summary(self) -> str:
        parts = [
            f"queued {self.queued}",
            f"sent {self.sent}",
            f"retrying {self.retrying}",
            f"failed {self.failed}",
        ]
        if self.deferred:
            parts.append(f"deferred {self.deferred} (cap {MAX_INSTANT_PER_CYCLE} per cycle)")
        if self.digests:
            parts.append(f"digests {self.digests}")
        return ", ".join(parts)


# ---------------------------------------------------------------- routing


def quiet_until(quiet: QuietHours | None, tz: str, now: datetime) -> datetime | None:
    """End of the quiet window if ``now`` is inside it, else None."""
    if quiet is None:
        return None
    local = now.astimezone(ZoneInfo(tz))
    start = dtime.fromisoformat(quiet.from_)
    end = dtime.fromisoformat(quiet.to)
    t = local.time()
    inside = (start <= t or t < end) if start > end else (start <= t < end)
    if not inside:
        return None
    end_day = local.date() if t < end else local.date() + timedelta(days=1)
    return datetime.combine(end_day, end, tzinfo=local.tzinfo).astimezone(UTC)


def plan(
    conn: sqlite3.Connection,
    config: ConfigBundle,
    now: datetime,
    report: OutboxReport,
    *,
    history: bool = False,
    require_configured: bool = True,
) -> list[Planned]:
    """Messages owed for pending findings. ``history`` also takes seed / rematch findings (dry run only)."""
    items = {i.id: i for i in config.watchlist.items}
    schedule = config.rules.schedule
    # newest first, so a history dry run shows recent threats rather than 2002 KEV entries
    sql = (
        "SELECT f.id, f.threat_key, f.watch_id, f.level, t.exploit_maturity FROM findings f"
        " JOIN threats t ON t.key = f.threat_key"
        " WHERE f.state IN ('new', 'updated') AND f.domain = 'security' AND f.level > 0"
        " AND (? OR f.origin = 'live') ORDER BY f.level DESC, f.id DESC"
    )
    rows = conn.execute(sql, (history,)).fetchall()
    planned: list[Planned] = []
    for row in rows:
        level = Level(row["level"])
        item = items.get(row["watch_id"])
        for route in config.rules.routes:
            if route.domain != "security" or level not in route.levels:
                continue
            mode = route.mode
            if (
                mode == "instant"
                and item is not None
                and item.batch
                and row["exploit_maturity"] != "exploited"
            ):
                mode = "digest"
            when = None
            if mode == "instant" and schedule.quiet_hours and level not in schedule.quiet_hours.allow:
                when = quiet_until(schedule.quiet_hours, schedule.timezone, now)
            refs = item.channels if item is not None and item.channels else route.channels
            for ref in refs:
                channel_id = ref.partition(":")[0]
                channel = config.channels.get(channel_id)
                reason = "unknown channel" if channel is None else not_configured(channel)
                # a dry run renders for active channels even before their secrets are set
                if reason and (require_configured or channel is None or reason == "inactive"):
                    report.skipped_channels[channel_id] = reason
                    continue
                planned.append(Planned(row["id"], row["threat_key"], ref, mode, level, when))
    report.planned = len(planned)
    return planned


def queue(conn: sqlite3.Connection, planned: list[Planned], now: datetime) -> int:
    stamp = now.isoformat()
    added = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for p in planned:
            cur = conn.execute(
                "INSERT OR IGNORE INTO notifications (finding_id, channel_ref, mode, idempotency_key, status,"
                " next_attempt_at, created_at, level) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
                (p.finding_id, p.channel_ref, p.mode, p.idempotency_key,
                 p.next_attempt_at.isoformat() if p.next_attempt_at else None, stamp, int(p.level)),
            )  # fmt: skip
            added += cur.rowcount
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return added


# ---------------------------------------------------------------- rendering and delivery


def render_group(
    messages: list[Message], channel: TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel
) -> dict[str, object]:
    level = max(m.level for m in messages)
    if isinstance(channel, EmailChannel | GoogleChatChannel):
        return telegram_group_payload(messages, silent=False)
    if isinstance(channel, TelegramChannel):
        return telegram_group_payload(messages, silent=level in channel.silent_levels)
    role = channel.role_id if channel.role_id and level in channel.role_mention_for else None
    return discord_group_payload(
        messages, username=channel.username, avatar_url=channel.avatar_url or None, role_id=role,
        icon_url=channel.avatar_url or None,
    )  # fmt: skip


def render(
    message: Message,
    channel: TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel,
    actions: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    if isinstance(channel, EmailChannel | GoogleChatChannel):
        return telegram_payload(message)  # the same text as Telegram, as an HTML mail (ADR-043)
    if isinstance(channel, TelegramChannel):
        return telegram_payload(
            message,
            silent=message.level in channel.silent_levels,
            preview=channel.link_preview,
            actions=actions,
        )
    role = channel.role_id if channel.role_id and message.level in channel.role_mention_for else None
    payload = discord_payload(
        message,
        username=channel.username,
        avatar_url=channel.avatar_url or None,
        role_id=role,
        icon_url=channel.avatar_url or None,
    )
    if actions:
        from waldo.discord_bot import components

        payload["components"] = components([actions])  # Done / Snooze / Mute through the bot (ADR-071)
    return payload


def _previous_message(conn: sqlite3.Connection, finding_id: int, channel_ref: str) -> str | None:
    row = conn.execute(
        "SELECT external_id FROM notifications WHERE finding_id = ? AND channel_ref = ? AND status = 'sent'"
        " AND external_id IS NOT NULL ORDER BY sent_at DESC LIMIT 1",
        (finding_id, channel_ref),
    ).fetchone()
    return str(row[0]) if row and row[0] else None


def _send(
    client: httpx.Client,
    channel: TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel,
    topic: str | None,
    payload: dict[str, object],
    reply_to: str | None,
) -> str:
    if isinstance(channel, EmailChannel | GoogleChatChannel):
        return send_text(client, channel, payload, reply_to=reply_to)
    if isinstance(channel, TelegramChannel):
        return send_telegram(client, channel, payload, topic=topic or None, reply_to=reply_to)
    return send_discord(client, channel, payload, reply_to=reply_to)


def _units(rows: list[sqlite3.Row], config: ConfigBundle) -> list[list[sqlite3.Row]]:
    """Send units: one row each, or one group per channel, item and level (ADR-033).

    A group needs ``grouping.min_findings`` rows at or below ``grouping.max_level``; escalations
    (already notified findings) always go alone, as replies to their first message.
    """
    rule = config.rules.grouping
    buckets: dict[tuple[str, str, int], list[sqlite3.Row]] = {}
    singles: list[list[sqlite3.Row]] = []
    for row in rows:
        if row["level"] > rule.max_level or row["notified_level"] is not None:
            singles.append([row])
            continue
        buckets.setdefault((row["channel_ref"], row["watch_id"], row["level"]), []).append(row)
    units = singles
    for bucket in buckets.values():
        units += [bucket] if len(bucket) >= rule.min_findings else [[r] for r in bucket]
    return sorted(units, key=lambda u: (-u[0]["level"], u[0]["id"]))


def deliver(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    report: OutboxReport,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    due = conn.execute(
        "SELECT n.*, f.watch_id, f.notified_level, f.domain FROM notifications n"
        " JOIN findings f ON f.id = n.finding_id"
        " WHERE n.status = 'pending' AND n.mode = 'instant'"
        " AND (n.next_attempt_at IS NULL OR n.next_attempt_at <= ?) ORDER BY n.level DESC, n.id",
        (now.isoformat(),),
    ).fetchall()
    # a muted watch item (the Mute button): below CRITICAL, its instant messages are dropped – the
    # digest still lists them (ADR-037)
    silenced = muted(conn, now)
    keep = []
    stale = (now - STALE_INSTANT).isoformat()
    for row in due:
        if row["created_at"] < stale:
            # a channel that was not configured for days (an email channel before SMTP was set):
            # old alerts are not news any more (ADR-043)
            conn.execute(
                "UPDATE notifications SET status = 'dropped', last_error = 'stale' WHERE id = ?", (row["id"],)
            )
        elif row["watch_id"] in silenced and row["level"] < Level.CRITICAL:
            conn.execute(
                "UPDATE notifications SET status = 'dropped', last_error = 'muted' WHERE id = ?", (row["id"],)
            )
        else:
            keep.append(row)
    units = _units(keep, config)
    report.deferred = sum(len(u) for u in units[MAX_INSTANT_PER_CYCLE:])  # the cap counts messages
    last_type: str | None = None
    for unit in units[:MAX_INSTANT_PER_CYCLE]:
        first = unit[0]
        channel_id, _, topic = first["channel_ref"].partition(":")
        channel = config.channels.get(channel_id)
        if (
            channel is None
            or not isinstance(channel, TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel)
            or not_configured(channel)
        ):
            continue  # left pending: it goes out once the channel is configured again
        if last_type is not None:
            sleep(SEND_GAP.get(channel.type, 0.5))
        last_type = channel.type
        messages = [build_message(conn, row["finding_id"], config) for row in unit]
        if not is_private(config, first["channel_ref"]):  # your versions and hosts stay private (ADR-055)
            messages = [replace(m, installed=None) for m in messages]
        if len(unit) == 1:
            message = messages[0]
            reply_to = (
                _previous_message(conn, first["finding_id"], first["channel_ref"])
                if message.escalated_from
                else None
            )
            buttons = first["domain"] == "security" and (
                (isinstance(channel, TelegramChannel) and channel.actions)
                or (
                    isinstance(channel, DiscordChannel) and channel.uses_bot and bool(channel.actions_role_id)
                )
            )
            actions = action_row(message.finding_id, config) if buttons else None
            payload = render(message, channel, actions=actions)
        else:
            reply_to = None
            payload = render_group(messages, channel)
        try:
            external_id = _send(client, channel, topic, payload, reply_to)
        except SendError as exc:
            for row in unit:
                _failed(conn, row, exc, now, report)
            continue
        for row in unit:
            _sent(conn, row, external_id, now)
        report.sent += len(unit)
        log.info(
            "notification sent", channel=first["channel_ref"], threat=messages[0].key,
            level=messages[0].level.name, grouped=len(unit),
        )  # fmt: skip


def _sent(conn: sqlite3.Connection, row: sqlite3.Row, external_id: str, now: datetime) -> None:
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "UPDATE notifications SET status = 'sent', sent_at = ?, external_id = ?, attempts = attempts + 1,"
        " last_error = NULL WHERE id = ?",
        (now.isoformat(), external_id or None, row["id"]),
    )
    conn.execute(
        "UPDATE findings SET state = 'notified', notified_level = MAX(COALESCE(notified_level, 0), ?)"
        " WHERE id = ?",
        (row["level"], row["finding_id"]),
    )
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, object, details) VALUES (?, 'waldo', 'notify', ?, ?)",
        (
            now.isoformat(),
            row["channel_ref"],
            json.dumps({"finding": row["finding_id"], "level": row["level"]}),
        ),
    )
    conn.execute("COMMIT")


def _failed(
    conn: sqlite3.Connection, row: sqlite3.Row, exc: SendError, now: datetime, report: OutboxReport
) -> None:
    attempts = row["attempts"] + (0 if exc.retry_after else 1)
    if exc.permanent or attempts >= MAX_ATTEMPTS:
        status, next_at = "failed", None
        report.failed += 1
    else:
        wait = (
            timedelta(seconds=exc.retry_after)
            if exc.retry_after
            else BACKOFF[min(attempts - 1, len(BACKOFF) - 1)]
        )
        status, next_at = "pending", (now + wait).isoformat()
        report.retrying += 1
    conn.execute(
        "UPDATE notifications SET status = ?, attempts = ?, last_error = ?, next_attempt_at = ? WHERE id = ?",
        (status, attempts, str(exc)[:500], next_at, row["id"]),
    )
    log.warning("notification failed", channel=row["channel_ref"], error=str(exc), status=status)


def run_outbox(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> OutboxReport:
    now = now or datetime.now(UTC)
    report = OutboxReport()
    report.queued = queue(conn, plan(conn, config, now, report), now)
    deliver(conn, client, config, now, report, sleep)
    report.digests = deliver_digests(conn, client, config, now, sleep=sleep)
    for channel_id, reason in report.skipped_channels.items():
        log.warning("channel skipped", channel=channel_id, reason=reason)
    return report


def dry_run(
    conn: sqlite3.Connection,
    config: ConfigBundle,
    out_dir: Path,
    now: datetime | None = None,
    *,
    history: bool = False,
    limit: int = 50,
) -> OutboxReport:
    """Render what would be sent, as files, without writing to the database or the network.

    Channels without secrets are rendered too; ``history`` includes seed / rematch findings so the
    layout can be checked before anything live arrives.
    """
    now = now or datetime.now(UTC)
    report = OutboxReport()
    planned = plan(conn, config, now, report, history=history, require_configured=False)
    out_dir.mkdir(parents=True, exist_ok=True)
    for p in planned[:limit]:
        channel = config.channels.get(p.channel_ref.partition(":")[0])
        if not isinstance(channel, TelegramChannel | DiscordChannel):
            continue
        message = build_message(conn, p.finding_id, config)
        stem = f"{p.level.name}-{p.threat_key}-{p.channel_ref.replace(':', '_')}-{p.mode}"
        target = out_dir / f"{stem}.json"
        target.write_text(
            json.dumps(render(message, channel), indent=2, ensure_ascii=False), encoding="utf-8"
        )
        report.files.append(target)
        if isinstance(channel, TelegramChannel):
            html_file = out_dir / f"{stem}.html"
            html_file.write_text(telegram_text(message), encoding="utf-8")
            report.files.append(html_file)
    return report
