"""The Discord bot (ADR-071): buttons under findings, slash commands, replies in place.

A Discord channel with ``bot_token`` and ``channel_id`` sends through the bot instead of a webhook
(``notify.channels.send_discord``). That gives what a webhook cannot:

* **buttons** – Done / Snooze / Mute under a finding, the same actions as in Telegram (ADR-037);
* **slash commands** – ``/menu``, ``/status``, ``/overdue``, ``/cve``, ``/find``, ``/fleet``,
  ``/exploits``, ``/dashboard``, ``/help``, registered for the server with
  ``waldo discord commands --apply``;
* **replies** – a later PoC or an escalation is a reply to the first message.

Button presses and commands arrive over the Discord gateway: one outgoing WebSocket the service
keeps open, no public URL, no privileged intents (``intents: 0`` – the bot reads no messages).
Only members with ``actions_role_id`` may press or ask; everyone else gets a short refusal that
only they see. Answers to commands are ephemeral: only the asker sees them, so hosts and versions
may be shown wherever the command is typed.

Secrets: the token is sent only in the Authorization header and the gateway's identify; it is never
logged, and errors carry status codes and Discord's own message, never a URL with a token.
"""

from __future__ import annotations

import contextlib
import html
import json
import random
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel
from waldo.logs import get_logger
from waldo.notify.channels import DISCORD_API, SendError, discord_bot_headers

log = get_logger(__name__)

EPHEMERAL = 64
COLOR = 0x3E63DD
# interaction callback types
PONG, REPLY, DEFER_REPLY, DEFER_UPDATE, UPDATE = 1, 4, 5, 6, 7
# gateway opcodes
DISPATCH, HEARTBEAT, IDENTIFY, RESUME, RECONNECT, INVALID_SESSION, HELLO, ACK = 0, 1, 2, 6, 7, 9, 10, 11
FATAL_CLOSE = {4004: "the bot token is wrong", 4010: "invalid shard", 4011: "sharding required",
               4012: "invalid API version", 4013: "invalid intents", 4014: "disallowed intents"}  # fmt: skip
GATEWAY = "wss://gateway.discord.gg"


# ---------------------------------------------------------------- converting Telegram answers


def components(rows: list[list[dict[str, str]]]) -> list[dict[str, Any]]:
    """Telegram inline keyboard rows → Discord action rows (5 buttons a row, 5 rows)."""
    out = []
    for row in rows[:5]:
        buttons: list[dict[str, Any]] = []
        for b in row[:5]:
            label = str(b.get("text", ""))[:80] or "·"
            if b.get("url"):
                buttons.append({"type": 2, "style": 5, "label": label, "url": b["url"]})
                continue
            custom = str(b.get("callback_data", ""))[:100]
            style = 3 if custom.startswith("w1:d:") else 2
            button: dict[str, Any] = {"type": 2, "style": style, "label": label, "custom_id": custom}
            if custom == "w1:x":  # a status label ("✅ Done · @x"), not an action
                button |= {"disabled": True, "custom_id": f"w1:x:{len(buttons)}"}
            buttons.append(button)
        if buttons:
            out.append({"type": 1, "components": buttons})
    return out


def markdown(text: str) -> str:
    """The HTML subset Waldo writes for Telegram → Discord Markdown."""
    md = re.sub(r'<a href="([^"]+)">([^<]+)</a>', r"[\2](\1)", text)
    md = re.sub(r"</?(?:b|strong)>", "**", md)
    md = re.sub(r"</?(?:i|em)>", "*", md)
    md = re.sub(r"</?code>", "`", md)
    md = re.sub(r"<br\s*/?>", "\n", md)
    md = re.sub(r"<[^>]+>", "", md)
    return html.unescape(md)


def message_body(body: dict[str, Any], *, ephemeral: bool) -> dict[str, Any]:
    """A reply_body answer ({"text", "reply_markup"}) as a Discord message: an embed, since its
    description holds 4096 characters and content only 2000."""
    out: dict[str, Any] = {
        "embeds": [{"description": markdown(str(body.get("text", "")))[:4096], "color": COLOR}],
        "allowed_mentions": {"parse": []},
        "components": components((body.get("reply_markup") or {}).get("inline_keyboard") or []),
    }
    if ephemeral:
        out["flags"] = EPHEMERAL
    return out


# ---------------------------------------------------------------- slash commands


def command_definitions() -> list[dict[str, Any]]:
    """What ``waldo discord commands --apply`` registers (type 1: a chat input command)."""
    from waldo.commands import COMMANDS

    options = {
        "cve": [{"type": 3, "name": "id", "description": "CVE-2026-1234 or GHSA-…", "required": True}],
        "find": [{"type": 3, "name": "query", "description": "a product or watch item", "required": True}],
        "fleet": [{"type": 3, "name": "query", "description": "a CVE or a package", "required": False}],
    }
    return [
        {"type": 1, "name": name, "description": text[:100], "options": options.get(name, []),
         "dm_permission": False}
        for name, text in COMMANDS
    ]  # fmt: skip


def _arg(data: dict[str, Any]) -> str:
    for option in data.get("options") or []:
        if isinstance(option, dict) and option.get("value") is not None:
            return str(option["value"]).strip()
    return ""


# ---------------------------------------------------------------- interactions


@dataclass
class Bot:
    """One bot token and the channels that use it."""

    token: str
    channels: list[DiscordChannel]
    application_id: str | None = None

    @property
    def headers(self) -> dict[str, str]:
        return discord_bot_headers(self.token)

    def roles_for(self, channel_id: str | None) -> set[str]:
        """Who may act here: the role of this channel, or – in another channel of the server –
        any of the bot's roles."""
        here = [c for c in self.channels if c.channel_id == channel_id and c.actions_role_id]
        pool = here or [c for c in self.channels if c.actions_role_id]
        return {str(c.actions_role_id) for c in pool}


def bots(config: ConfigBundle) -> list[Bot]:
    """Bots whose buttons and commands are on (``actions_role_id`` set)."""
    found: dict[str, Bot] = {}
    for channel in config.channels.channels:
        if (
            isinstance(channel, DiscordChannel)
            and channel.active
            and channel.uses_bot
            and channel.actions_role_id
        ):
            assert channel.bot_token is not None
            token = channel.bot_token.get_secret_value()
            found.setdefault(token, Bot(token, [])).channels.append(channel)
    return list(found.values())


def _who(member: dict[str, Any]) -> str:
    user = member.get("user") or {}
    name = member.get("nick") or user.get("global_name") or user.get("username") or user.get("id") or "?"
    return str(name)[:32]


def respond(client: httpx.Client, interaction: dict[str, Any], kind: int, data: dict[str, Any] | None = None,
            files: dict[str, tuple[str, bytes, str]] | None = None) -> None:  # fmt: skip
    """Answer an interaction (within 3 s); the interaction token is the credential, no bot token."""
    url = f"{DISCORD_API}/interactions/{interaction['id']}/{interaction['token']}/callback"
    body: dict[str, Any] = {"type": kind}
    if data is not None:
        body["data"] = data
    try:
        if files:
            r = client.post(url, data={"payload_json": json.dumps(body)}, files=files, timeout=30.0)
        else:
            r = client.post(url, json=body, timeout=15.0)
    except httpx.HTTPError as exc:
        raise SendError(f"discord interaction: {type(exc).__name__}") from None
    if r.status_code >= 400:
        raise SendError(
            f"discord interaction HTTP {r.status_code}", permanent=r.status_code in (400, 401, 404)
        )


def followup(client: httpx.Client, interaction: dict[str, Any], data: dict[str, Any],
             files: dict[str, tuple[str, bytes, str]] | None = None) -> None:  # fmt: skip
    """A message after a deferred answer (the dashboard file)."""
    url = f"{DISCORD_API}/webhooks/{interaction['application_id']}/{interaction['token']}"
    try:
        r = client.post(url, data={"payload_json": json.dumps(data)}, files=files or {}, timeout=60.0)
    except httpx.HTTPError as exc:
        raise SendError(f"discord follow-up: {type(exc).__name__}") from None
    if r.status_code >= 400:
        raise SendError(f"discord follow-up HTTP {r.status_code}")


def edit_original(client: httpx.Client, interaction: dict[str, Any], data: dict[str, Any]) -> None:
    """Change the message a deferred button press came from."""
    url = f"{DISCORD_API}/webhooks/{interaction['application_id']}/{interaction['token']}/messages/@original"
    try:
        r = client.patch(url, json=data, timeout=15.0)
    except httpx.HTTPError as exc:
        raise SendError(f"discord edit: {type(exc).__name__}") from None
    if r.status_code >= 400:
        raise SendError(f"discord edit HTTP {r.status_code}")


def _deny(client: httpx.Client, interaction: dict[str, Any]) -> None:
    respond(client, interaction, REPLY, {"content": "Only the security team's role can use Waldo here.",
                                         "flags": EPHEMERAL, "allowed_mentions": {"parse": []}})  # fmt: skip


def _dashboard(conn: sqlite3.Connection, client: httpx.Client, config: ConfigBundle,
               interaction: dict[str, Any], now: datetime, data_dir: Path | None) -> None:  # fmt: skip
    if data_dir is None:
        respond(client, interaction, REPLY, {"content": "The dashboard is written by the service.",
                                             "flags": EPHEMERAL})  # fmt: skip
        return
    respond(client, interaction, DEFER_REPLY, {"flags": EPHEMERAL})
    from waldo.dashboard import write_dashboard

    path = write_dashboard(conn, config, data_dir, now)
    text = {"content": "📊 **Security status** – open in a browser", "flags": EPHEMERAL}
    followup(client, interaction, text, files={"files[0]": (path.name, path.read_bytes(), "text/html")})


def _replace_actions(rows: list[dict[str, Any]], new: list[dict[str, str]]) -> list[dict[str, Any]]:
    """The message's action rows with the Done / Snooze / Mute row replaced by ``new``."""
    keep = [
        r
        for r in rows
        if not any(str(c.get("custom_id", "")).startswith("w1:") for c in r.get("components", []))
    ]
    return [*keep, *components([new])]


def handle_interaction(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    bot: Bot,
    interaction: dict[str, Any],
    now: datetime,
    data_dir: Path | None = None,
) -> None:
    """One button press or slash command."""
    from waldo.actions import apply, parse
    from waldo.commands import BACK, CVE_RE, cve_card, reply_body

    kind = interaction.get("type")
    if kind == 1:
        respond(client, interaction, PONG)
        return
    member = interaction.get("member") or {}
    roles = {str(r) for r in member.get("roles") or []}
    channel_id = str(interaction.get("channel_id") or "")
    if not roles & bot.roles_for(channel_id):
        log.warning("discord action refused", channel=channel_id, user=(member.get("user") or {}).get("id"))
        _deny(client, interaction)
        return
    data = interaction.get("data") or {}
    if kind == 2:  # a slash command
        command, arg = str(data.get("name", "")), _arg(data)
        log.info("discord command", command=command, user=(member.get("user") or {}).get("id"))
        if command == "dashboard":
            _dashboard(conn, client, config, interaction, now, data_dir)
            return
        if command == "cve" and not CVE_RE.match(arg):
            body: dict[str, Any] | None = {"text": "Usage: /cve CVE-2026-1234"}
        else:
            body = reply_body(conn, config, command, arg, now, private=True)  # ephemeral: only the asker
        respond(
            client, interaction, REPLY, message_body(body or {"text": "Unknown command."}, ephemeral=True)
        )
        return
    if kind != 3:
        return
    custom = str(data.get("custom_id", ""))
    message = interaction.get("message") or {}
    parsed = parse(custom)
    if parsed is not None:
        verb, finding_id = parsed
        # acknowledge at once: Discord waits 3 s, and a running cycle may hold the database for longer
        respond(client, interaction, DEFER_UPDATE)
        conn.execute("BEGIN IMMEDIATE")
        try:
            outcome = apply(conn, config, verb, finding_id, _who(member), now)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        log.info("discord action", action=verb, finding=finding_id, user=(member.get("user") or {}).get("id"))
        if outcome.row is None:
            followup(client, interaction, {"content": outcome.answer, "flags": EPHEMERAL})
        else:
            rows = _replace_actions(message.get("components") or [], outcome.row)
            edit_original(client, interaction, {"components": rows})
        return
    head, _, value = custom.partition(":")
    if head == "c":  # a CVE from /find
        respond(
            client,
            interaction,
            REPLY,
            message_body(cve_card(conn, config, value, private=True), ephemeral=True),
        )
    elif head == "m" and value == "dashboard":
        _dashboard(conn, client, config, interaction, now, data_dir)
    elif head == "m":  # the menu: the answer replaces it, with a way back
        body = reply_body(conn, config, value, "", now, private=True) or {"text": "?"}
        if value != "menu":
            body["reply_markup"] = BACK
        respond(client, interaction, UPDATE, message_body(body, ephemeral=False))
    else:
        respond(client, interaction, DEFER_UPDATE)


# ---------------------------------------------------------------- the gateway


class Socket(Protocol):
    def send(self, message: str) -> None: ...
    def recv(self, timeout: float | None = None) -> str | bytes: ...
    def close(self) -> None: ...


class FatalError(RuntimeError):
    """Reconnecting will not help (a wrong token, intents)."""


@dataclass
class Session:
    """What a resume needs."""

    session_id: str | None = None
    resume_url: str | None = None
    seq: int | None = None
    handled: int = 0
    events: list[str] = field(default_factory=list)


def identify(token: str) -> dict[str, Any]:
    properties = {"os": "linux", "browser": "waldo", "device": "waldo"}
    return {"op": IDENTIFY, "d": {"token": token, "intents": 0, "properties": properties}}


def run_session(
    ws: Socket,
    bot: Bot,
    session: Session,
    on_interaction: Callable[[dict[str, Any]], None],
    stop: threading.Event,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Speak the gateway protocol on an open socket until it should be reopened; returns why
    ("stop", "reconnect", "invalid", "zombie")."""
    hello = json.loads(ws.recv(timeout=30))
    if hello.get("op") != HELLO:
        return "reconnect"
    interval = float(hello["d"]["heartbeat_interval"]) / 1000
    if session.session_id and session.seq is not None:
        ws.send(json.dumps({"op": RESUME, "d": {"token": bot.token, "session_id": session.session_id,
                                                "seq": session.seq}}))  # fmt: skip
    else:
        ws.send(json.dumps(identify(bot.token)))
    beat_at = clock() + interval * random.random()  # noqa: S311 – jitter, not security
    acked = True
    while not stop.is_set():
        if clock() >= beat_at:
            if not acked:
                return "zombie"  # no ACK for the last heartbeat: the connection is dead
            ws.send(json.dumps({"op": HEARTBEAT, "d": session.seq}))
            acked, beat_at = False, clock() + interval
        try:
            raw = ws.recv(timeout=max(0.1, min(5.0, beat_at - clock())))
        except TimeoutError:
            continue
        msg = json.loads(raw)
        op = msg.get("op")
        if op == DISPATCH:
            session.seq = msg.get("s", session.seq)
            event = str(msg.get("t"))
            session.events.append(event)
            if event == "READY":
                d = msg.get("d") or {}
                session.session_id = d.get("session_id")
                session.resume_url = d.get("resume_gateway_url")
                bot.application_id = str((d.get("application") or {}).get("id") or bot.application_id or "")
                log.info("discord gateway ready", bot=(d.get("user") or {}).get("username"))
            elif event == "INTERACTION_CREATE":
                session.handled += 1
                on_interaction(msg.get("d") or {})
        elif op == HEARTBEAT:
            ws.send(json.dumps({"op": HEARTBEAT, "d": session.seq}))
        elif op == ACK:
            acked = True
        elif op == RECONNECT:
            return "reconnect"
        elif op == INVALID_SESSION:
            if not msg.get("d"):
                session.session_id = session.seq = None
            return "invalid"
    return "stop"


class DiscordGateway(threading.Thread):
    """Keeps one gateway connection per bot open while the service runs."""

    def __init__(self, db_path: Path, config: ConfigBundle, bot: Bot, stop: threading.Event,
                 data_dir: Path | None = None, paused: threading.Event | None = None) -> None:  # fmt: skip
        super().__init__(name="discord-gateway", daemon=True)
        self.db_path, self.config, self.bot, self.stop = db_path, config, bot, stop
        self.data_dir, self.paused = data_dir, paused
        self.session = Session()

    def _gateway_url(self, client: httpx.Client) -> str:
        if self.session.resume_url and self.session.session_id:
            return self.session.resume_url
        try:
            r = client.get(f"{DISCORD_API}/gateway/bot", headers=self.bot.headers, timeout=15.0)
            if r.status_code == 401:
                raise FatalError("the bot token is wrong")
            if r.status_code == 200:
                return str(r.json().get("url") or GATEWAY)
        except httpx.HTTPError:
            pass
        return GATEWAY

    def run(self) -> None:
        from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI
        from websockets.sync.client import connect as ws_connect

        from waldo.store import connect

        conn = connect(self.db_path)
        backoff = 1.0
        try:
            with httpx.Client(headers={"User-Agent": "waldo"}) as client:

                def on_interaction(interaction: dict[str, Any]) -> None:
                    try:
                        handle_interaction(conn, client, self.config, self.bot, interaction,
                                           datetime.now(UTC), self.data_dir)  # fmt: skip
                    except SendError as exc:
                        log.warning("discord interaction not answered", error=str(exc))
                    except Exception:
                        log.exception("discord interaction crashed")

                while not self.stop.is_set():
                    if self.paused is not None and self.paused.is_set():
                        self.stop.wait(30)
                        continue
                    try:
                        url = self._gateway_url(client)
                        with ws_connect(f"{url}/?v=10&encoding=json", open_timeout=20,
                                        max_size=8 * 1024 * 1024) as ws:  # fmt: skip
                            why = run_session(ws, self.bot, self.session, on_interaction, self.stop)
                        backoff = 1.0
                        if why == "invalid":
                            self.stop.wait(1 + 4 * random.random())  # noqa: S311
                    except FatalError as exc:
                        log.error("discord gateway stopped", reason=str(exc))
                        return
                    except ConnectionClosed as exc:
                        code = exc.rcvd.code if exc.rcvd else None
                        if code in FATAL_CLOSE:
                            log.error("discord gateway stopped", reason=FATAL_CLOSE[code], code=code)
                            return
                        if code in (4007, 4009):  # bad seq / session timed out: start a new session
                            self.session = Session()
                        log.info("discord gateway closed", code=code)
                    except (OSError, TimeoutError, InvalidHandshake, InvalidURI, ValueError) as exc:
                        log.warning("discord gateway unreachable", error=type(exc).__name__)
                        self.session.resume_url = None
                        self.stop.wait(backoff)
                        backoff = min(backoff * 2, 300.0)
        finally:
            conn.close()
            log.info("discord gateway stopped")


def start_gateways(db_path: Path, config: ConfigBundle, stop: threading.Event, data_dir: Path | None,
                   paused: threading.Event | None) -> list[DiscordGateway]:  # fmt: skip
    threads = [DiscordGateway(db_path, config, bot, stop, data_dir, paused) for bot in bots(config)]
    for thread in threads:
        thread.start()
    return threads


# ---------------------------------------------------------------- registering commands


def register_commands(client: httpx.Client, channel: DiscordChannel, *, apply: bool) -> tuple[str, list[str]]:
    """The server of ``channel`` and the commands there; with ``apply``, replace them with Waldo's
    (guild commands: visible at once, unlike global ones)."""
    assert channel.bot_token is not None
    headers = discord_bot_headers(channel.bot_token.get_secret_value())

    def call(method: str, path: str, **kwargs: Any) -> Any:
        try:
            r = client.request(method, f"{DISCORD_API}{path}", headers=headers, timeout=20.0, **kwargs)
        except httpx.HTTPError as exc:
            raise SendError(f"discord: {type(exc).__name__}") from None
        if r.status_code >= 400:
            message = ""
            with contextlib.suppress(ValueError):
                message = str(r.json().get("message", ""))[:200]
            raise SendError(f"discord {path.split('/')[1]} HTTP {r.status_code}: {message}",
                            permanent=r.status_code in (401, 403, 404))  # fmt: skip
        return r.json() if r.content else None

    app = call("GET", "/oauth2/applications/@me")
    guild = call("GET", f"/channels/{channel.channel_id}").get("guild_id")
    if not guild:
        raise SendError("this channel is not in a server")
    path = f"/applications/{app['id']}/guilds/{guild}/commands"
    current = call("PUT", path, json=command_definitions()) if apply else call("GET", path)
    return str(guild), sorted(str(c.get("name")) for c in current or [])
