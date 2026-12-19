"""Telegram buttons under findings: Done, Snooze, Mute (ADR-037).

A single finding in Telegram carries a row of callback buttons. Pressing one sends a callback
query to the bot; the service reads them with long polling (getUpdates) in a background thread,
applies the action to the database and replaces the button row with what was done and an Undo.

* **Done** – the finding is handled (state ``acked``): no reminders, counted as done in the
  weekly report.
* **Snooze** – no reminder until ``rules.reminders.snooze`` has passed.
* **Mute** – the watch item's instant messages below CRITICAL go to the digest instead, for
  ``rules.reminders.mute``. CRITICAL always comes through.

Only callbacks from the configured chat are accepted, and – with ``actions_from`` – only from
those Telegram users. The callback data names an action and a finding id, nothing else; an
unknown or stale id is answered and ignored.

The poller also asks for messages, so the chats and topics it sees are kept for
``waldo telegram discover`` (getUpdates hands each update to one reader only).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import TelegramChannel
from waldo.logs import get_logger
from waldo.notify.channels import TELEGRAM_API, SendError, telegram_call

log = get_logger(__name__)

PREFIX = "w1"
VERBS = {"d": "done", "s": "snooze", "m": "mute", "u": "undo"}
SEEN_KEY = "telegram.seen"
POLL_S = 25


def _days(seconds: float) -> str:
    days = round(seconds / 86400)
    return f"{days}d" if days >= 1 else f"{round(seconds / 3600)}h"


def action_row(finding_id: int, config: ConfigBundle) -> list[dict[str, str]]:
    r = config.rules.reminders
    return [
        {"text": "✅ Done", "callback_data": f"{PREFIX}:d:{finding_id}"},
        {"text": f"💤 Snooze {_days(r.snooze.total_seconds())}", "callback_data": f"{PREFIX}:s:{finding_id}"},
        {"text": f"🔇 Mute {_days(r.mute.total_seconds())}", "callback_data": f"{PREFIX}:m:{finding_id}"},
    ]


def parse(data: str) -> tuple[str, int] | None:
    parts = data.split(":")
    if len(parts) != 3 or parts[0] != PREFIX or parts[1] not in VERBS or not parts[2].isdigit():
        return None
    return VERBS[parts[1]], int(parts[2])


def _who(user: dict[str, Any]) -> str:
    name = user.get("username")
    return f"@{name}" if name else str(user.get("first_name") or user.get("id") or "?")[:32]


@dataclass
class Outcome:
    answer: str  # the toast the user sees
    row: list[dict[str, str]] | None  # the new button row; None: leave the message as it is


def apply(conn: sqlite3.Connection, config: ConfigBundle, verb: str, finding_id: int, who: str,
          now: datetime) -> Outcome:  # fmt: skip
    finding = conn.execute("SELECT id, watch_id, state FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if finding is None:
        return Outcome("This finding no longer exists", None)
    r = config.rules.reminders
    undo = {"text": "↩️ Undo", "callback_data": f"{PREFIX}:u:{finding_id}"}
    stamp = now.isoformat()
    if verb == "done":
        conn.execute(
            "UPDATE findings SET state = 'acked', acked_at = ?, acked_by = ?, snooze_until = NULL"
            " WHERE id = ?",
            (stamp, who, finding_id),
        )
        conn.execute(
            "UPDATE notifications SET status = 'dropped', last_error = 'done' WHERE finding_id = ?"
            " AND status = 'pending' AND mode = 'instant'",
            (finding_id,),
        )
        return Outcome("Marked as done", [{"text": f"✅ Done · {who}", "callback_data": "w1:x"}, undo])
    if verb == "snooze":
        until = now + r.snooze
        conn.execute("UPDATE findings SET snooze_until = ? WHERE id = ?", (until.isoformat(), finding_id))
        day = until.strftime("%-d %b")
        return Outcome(
            f"No reminders until {day}", [{"text": f"💤 Until {day} · {who}", "callback_data": "w1:x"}, undo]
        )
    if verb == "mute":
        until = now + r.mute
        conn.execute(
            "INSERT INTO mutes (watch_id, until, by, created_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(watch_id) DO UPDATE SET until = excluded.until, by = excluded.by",
            (finding["watch_id"], until.isoformat(), who, stamp),
        )
        day = until.strftime("%-d %b")
        item = finding["watch_id"]
        return Outcome(
            f"{item}: below CRITICAL to the digest until {day}",
            [{"text": f"🔇 {item} until {day} · {who}"[:60], "callback_data": "w1:x"}, undo],
        )
    # undo: back to how it was before any button
    conn.execute(
        "UPDATE findings SET state = CASE WHEN state = 'acked' THEN 'notified' ELSE state END,"
        " acked_at = NULL, acked_by = NULL, snooze_until = NULL WHERE id = ?",
        (finding_id,),
    )
    conn.execute("DELETE FROM mutes WHERE watch_id = ?", (finding["watch_id"],))
    return Outcome("Undone", action_row(finding_id, config))


def muted(conn: sqlite3.Connection, now: datetime) -> set[str]:
    rows = conn.execute("SELECT watch_id FROM mutes WHERE until > ?", (now.isoformat(),))
    return {r[0] for r in rows}


# ---------------------------------------------------------------- polling


def _replace_row(markup: dict[str, Any] | None, row: list[dict[str, str]]) -> dict[str, Any]:
    rows = [r for r in (markup or {}).get("inline_keyboard") or []
            if not any(str(b.get("callback_data", "")).startswith(PREFIX) for b in r)]  # fmt: skip
    return {"inline_keyboard": [*rows, row]}


def remember_chats(conn: sqlite3.Connection, messages: list[dict[str, Any]]) -> None:
    """Keep chats and topics seen in messages, for ``waldo telegram discover``."""
    if not messages:
        return
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (SEEN_KEY,)).fetchone()
    seen: dict[str, Any] = json.loads(row[0]) if row else {}
    for msg in messages:
        chat = msg.get("chat") or {}
        if "id" not in chat:
            continue
        entry = seen.setdefault(str(chat["id"]), {
            "title": chat.get("title") or chat.get("username"), "type": chat.get("type"),
            "forum": chat.get("is_forum", False), "topics": {},
        })  # fmt: skip
        thread = msg.get("message_thread_id")
        if thread and msg.get("is_topic_message"):
            created = (msg.get("forum_topic_created")
                       or (msg.get("reply_to_message") or {}).get("forum_topic_created") or {})  # fmt: skip
            entry["topics"][str(thread)] = created.get("name") or entry["topics"].get(str(thread), "?")
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (SEEN_KEY, json.dumps(seen)),
    )


def handle(conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle, token: str,
           channels: list[TelegramChannel], update: dict[str, Any], now: datetime,
           data_dir: Path | None = None) -> None:  # fmt: skip
    query = update.get("callback_query")
    if not query:
        return
    message = query.get("message") or {}
    chat = str((message.get("chat") or {}).get("id", ""))
    user = query.get("from") or {}
    channel = next((c for c in channels if c.chat_id == chat), None)
    allowed = channel is not None and (not channel.actions_from or user.get("id") in channel.actions_from)
    parsed = parse(str(query.get("data", "")))
    answer = {"callback_query_id": query["id"]}
    if not allowed:
        telegram_call(client, token, "answerCallbackQuery", answer | {"text": "Not allowed"})
        log.warning("telegram action refused", chat=chat, user=user.get("id"))
        return
    data = str(query.get("data", ""))
    if parsed is None and data.startswith(("m:", "c:")) and channel is not None:  # bot menu (ADR-063)
        from waldo.commands import on_button

        telegram_call(client, token, "answerCallbackQuery", answer)
        on_button(conn, client, config, token, channel, message, data, now, data_dir)
        return
    if parsed is None:  # the status button, or something else
        telegram_call(client, token, "answerCallbackQuery", answer)
        return
    verb, finding_id = parsed
    conn.execute("BEGIN IMMEDIATE")
    try:
        outcome = apply(conn, config, verb, finding_id, _who(user), now)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    log.info("telegram action", action=verb, finding=finding_id, user=user.get("id"))
    telegram_call(client, token, "answerCallbackQuery", answer | {"text": outcome.answer})
    if outcome.row is not None and message.get("message_id"):
        try:
            telegram_call(client, token, "editMessageReplyMarkup", {
                "chat_id": message["chat"]["id"], "message_id": message["message_id"],
                "reply_markup": _replace_row(message.get("reply_markup"), outcome.row),
            })  # fmt: skip
        except SendError as exc:  # an old message (48 h) can no longer be edited: the action stands
            log.info("telegram buttons not updated", error=str(exc))


def _offset_key(token: str) -> str:
    return "telegram.offset:" + hashlib.sha256(token.encode()).hexdigest()[:12]


def bot_name(conn: sqlite3.Connection, client: httpx.Client, token: str) -> str | None:
    """The bot's @username, asked once (getMe) and kept: /status@other_bot is not ours."""
    meta = "telegram.username:" + hashlib.sha256(token.encode()).hexdigest()[:12]
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (meta,)).fetchone()
    if row:
        return str(row[0])
    try:
        name = str(telegram_call(client, token, "getMe", {}).get("username") or "")
    except SendError:
        return None
    if name:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (meta, name))
    return name or None


def poll_once(conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle, token: str,
              channels: list[TelegramChannel], wait: int, data_dir: Path | None = None) -> int:  # fmt: skip
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (_offset_key(token),)).fetchone()
    body = {"offset": int(row[0]) if row else 0, "timeout": wait,
            "allowed_updates": ["callback_query", "message"]}  # fmt: skip
    try:
        response = client.post(f"{TELEGRAM_API}/bot{token}/getUpdates", json=body,
                               timeout=httpx.Timeout(wait + 15.0, connect=10.0))  # fmt: skip
    except httpx.HTTPError as exc:
        raise SendError(f"telegram getUpdates: {type(exc).__name__}") from None
    data = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
    if not data.get("ok"):
        reason = str(data.get("description", ""))[:200]
        raise SendError(f"telegram getUpdates HTTP {response.status_code}: {reason}",
                        permanent=response.status_code == 409)  # fmt: skip
    updates = data.get("result") or []
    if not updates:
        return 0
    now = datetime.now(UTC)
    remember_chats(conn, [u["message"] for u in updates if u.get("message")])
    asks = any(str((u.get("message") or {}).get("text") or "").startswith("/") for u in updates)
    bot = bot_name(conn, client, token) if asks else None
    for update in updates:
        try:
            if update.get("message"):
                from waldo.commands import handle_message

                handle_message(conn, client, config, token, channels, update["message"], now, bot, data_dir)
            else:
                handle(conn, client, config, token, channels, update, now, data_dir)
        except (SendError, sqlite3.Error, OSError) as exc:
            log.warning("telegram action failed", error=str(exc))
    last = max(int(u["update_id"]) for u in updates)
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (_offset_key(token), str(last + 1)),
    )
    return len(updates)


def action_bots(config: ConfigBundle) -> dict[str, list[TelegramChannel]]:
    bots: dict[str, list[TelegramChannel]] = {}
    for channel in config.channels.channels:
        if isinstance(channel, TelegramChannel) and channel.actions and channel.bot_token.get_secret_value():
            bots.setdefault(channel.bot_token.get_secret_value(), []).append(channel)
    return bots


class ActionPoller(threading.Thread):
    """Long-polls the bots for button presses while the service runs."""

    def __init__(self, db_path: Path, config: ConfigBundle, stop: threading.Event,
                 data_dir: Path | None = None, paused: threading.Event | None = None) -> None:  # fmt: skip
        super().__init__(name="telegram-actions", daemon=True)
        self.db_path, self.config, self.stop, self.data_dir = db_path, config, stop, data_dir
        self.paused = paused  # on battery (ADR-060): no polling until the service resumes

    def run(self) -> None:
        from waldo.store import connect

        bots = action_bots(self.config)
        if not bots:
            return
        wait = max(5, POLL_S // len(bots))
        conn = connect(self.db_path)
        try:
            with httpx.Client(headers={"User-Agent": "waldo"}) as client:
                while not self.stop.is_set():
                    if self.paused is not None and self.paused.is_set():
                        self.stop.wait(30)
                        continue
                    for token, channels in bots.items():
                        try:
                            poll_once(conn, client, self.config, token, channels, wait, self.data_dir)
                        except SendError as exc:
                            log.warning("telegram polling failed", error=str(exc))
                            # 409: the bot has a webhook; buttons cannot work – try again rarely
                            self.stop.wait(600 if exc.permanent else 30)
                        except Exception:
                            log.exception("telegram polling crashed")
                            self.stop.wait(60)
        finally:
            conn.close()
            log.info("telegram polling stopped")
