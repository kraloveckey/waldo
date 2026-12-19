"""The Discord bot: sending through it, buttons, slash commands, the gateway (ADR-071)."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from test_actions import finding, threat
from test_notify import ENV
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import DiscordChannel
from waldo.core.models import Level
from waldo.discord_bot import (
    Bot,
    Session,
    bots,
    command_definitions,
    components,
    handle_interaction,
    markdown,
    message_body,
    register_commands,
    run_session,
)
from waldo.notify.channels import send_discord
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
BOT_ENV = ENV  # the example channels use the bot


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "d.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=BOT_ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def channel(**extra: Any) -> DiscordChannel:
    return DiscordChannel.model_validate({"id": "d", "type": "discord", "allowed_mentions": "none", **extra})


def test_a_channel_needs_a_webhook_or_the_bot() -> None:
    assert channel(webhook_url="https://discord.com/api/webhooks/1/x").uses_bot is False
    assert channel(bot_token="t", channel_id="555").uses_bot is True
    with pytest.raises(ValidationError, match="webhook_url, or bot_token and channel_id"):
        channel(bot_token="t")
    with pytest.raises(ValidationError, match="numeric channel id"):
        channel(bot_token="t", channel_id="#cve")
    assert channel(bot_token="", channel_id="").uses_bot is False  # unset env: not configured


def test_bot_sends_to_the_channel_with_buttons_and_replies() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"id": "9001"})

    payload = {"username": "Waldo", "avatar_url": "https://x", "embeds": [{"title": "t"}],
               "components": components([[{"text": "✅ Done", "callback_data": "w1:d:7"}]])}  # fmt: skip
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert (
            send_discord(client, channel(bot_token="tok", channel_id="555"), payload, reply_to="42") == "9001"
        )
        send_discord(
            client, channel(webhook_url="https://discord.com/api/webhooks/1/x"), payload, reply_to="42"
        )
    bot, hook = seen
    assert str(bot.url) == "https://discord.com/api/v10/channels/555/messages"
    assert bot.headers["Authorization"] == "Bot tok"
    body = json.loads(bot.content)
    assert "username" not in body and body["message_reference"]["message_id"] == "42"
    assert body["components"][0]["components"][0]["custom_id"] == "w1:d:7"
    hook_body = json.loads(hook.content)
    assert "components" not in hook_body and "message_reference" not in hook_body  # a webhook cannot
    assert "Authorization" not in hook.headers and hook.url.params["wait"] == "true"


def test_components_and_markdown() -> None:
    rows = components([
        [{"text": "✅ Done", "callback_data": "w1:d:1"}, {"text": "💤 Snooze 7d", "callback_data": "w1:s:1"}],
        [{"text": "NVD", "url": "https://nvd.nist.gov/x"}],
        [{"text": "✅ Done · Alice", "callback_data": "w1:x"}, {"text": "↩️ Undo", "callback_data": "w1:u:1"}],
    ])  # fmt: skip
    assert rows[0]["components"][0]["style"] == 3 and rows[0]["components"][1]["style"] == 2
    assert rows[1]["components"][0] == {
        "type": 2,
        "style": 5,
        "label": "NVD",
        "url": "https://nvd.nist.gov/x",
    }
    assert rows[2]["components"][0]["disabled"] is True
    assert markdown('<b>Bold</b> <a href="https://e.org">x &amp; y</a> <i>i</i>') == (
        "**Bold** [x & y](https://e.org) *i*"
    )
    body = message_body({"text": "<b>Hi</b>"}, ephemeral=True)
    assert body["flags"] == 64 and body["embeds"][0]["description"] == "**Hi**"


def test_command_definitions_fit_discord() -> None:
    defs = command_definitions()
    names = [d["name"] for d in defs]
    assert {"menu", "status", "cve", "find", "fleet", "dashboard"} <= set(names)
    assert all(len(d["description"]) <= 100 and d["name"].islower() for d in defs)
    assert next(d for d in defs if d["name"] == "cve")["options"][0]["required"] is True


def test_bots_need_the_role(bundle: ConfigBundle) -> None:
    found = bots(bundle)
    assert len(found) == 1 and found[0].token == "bot-secret"
    assert found[0].roles_for("555") == {"777"} and found[0].roles_for("999") == {"777"}


class Answers:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("content-type", "").startswith("multipart"):
            self.calls.append((request.url.path, {"multipart": True}))
        else:
            self.calls.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(204)


def interaction(kind: int, data: dict[str, Any], roles: list[str], **extra: Any) -> dict[str, Any]:
    member = {"roles": roles, "user": {"id": "u1", "username": "alice"}}
    return {"id": "1", "token": "itok", "application_id": "app", "type": kind, "channel_id": "555",
            "member": member, "data": data, **extra}  # fmt: skip


def test_buttons_apply_and_replace_the_row(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    threat(conn, "CVE-2026-1000")
    fid = finding(conn, "CVE-2026-1000", "keycloak", Level.HIGH, 1)
    answers = Answers()
    bot = bots(bundle)[0]
    message = {"components": [
        {"type": 1, "components": [{"type": 2, "style": 5, "label": "NVD", "url": "https://nvd.nist.gov/x"}]},
        *components([[{"text": "✅ Done", "callback_data": f"w1:d:{fid}"}]]),
    ]}  # fmt: skip
    press = {"custom_id": f"w1:d:{fid}"}
    with httpx.Client(transport=httpx.MockTransport(answers)) as client:
        handle_interaction(conn, client, bundle, bot, interaction(3, press, ["111"], message=message), NOW)
        assert conn.execute("SELECT state FROM findings WHERE id = ?", (fid,)).fetchone()[0] == "notified"
        handle_interaction(conn, client, bundle, bot, interaction(3, press, ["777"], message=message), NOW)
    denied, ack, done = answers.calls
    assert denied[1]["data"]["flags"] == 64 and "role" in denied[1]["data"]["content"]
    assert ack == ("/api/v10/interactions/1/itok/callback", {"type": 6})
    assert done[0] == "/api/v10/webhooks/app/itok/messages/@original"
    rows = done[1]["components"]
    assert rows[0]["components"][0]["label"] == "NVD"  # the links stay
    assert rows[1]["components"][0]["label"].startswith("✅ Done · alice")
    assert rows[1]["components"][1]["custom_id"] == f"w1:u:{fid}"
    state, by = conn.execute("SELECT state, acked_by FROM findings WHERE id = ?", (fid,)).fetchone()
    assert (state, by) == ("acked", "alice")


def test_slash_commands_answer_only_the_asker(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    answers = Answers()
    bot = bots(bundle)[0]
    bad_cve = {"name": "cve", "options": [{"name": "id", "value": "x"}]}
    with httpx.Client(transport=httpx.MockTransport(answers)) as client:
        handle_interaction(conn, client, bundle, bot, interaction(2, {"name": "status"}, ["777"]), NOW)
        handle_interaction(conn, client, bundle, bot, interaction(2, bad_cve, ["777"]), NOW)
        handle_interaction(conn, client, bundle, bot, interaction(2, {"name": "menu"}, ["777"]), NOW)
        handle_interaction(conn, client, bundle, bot, interaction(3, {"custom_id": "m:help"}, ["777"]), NOW)
        handle_interaction(conn, client, bundle, bot, interaction(2, {"name": "fleet"}, ["777"]), NOW)
    status, usage, menu, help_, fleet = (c[1] for c in answers.calls)
    assert status["type"] == 4 and status["data"]["flags"] == 64 and status["data"]["embeds"]
    assert "Usage: /cve" in usage["data"]["embeds"][0]["description"]
    assert [b["custom_id"] for b in menu["data"]["components"][0]["components"]] == ["m:status", "m:overdue"]
    assert help_["type"] == 7 and help_["data"]["components"][0]["components"][0]["custom_id"] == "m:menu"
    assert "private topics" not in fleet["data"]["embeds"][0]["description"]  # ephemeral counts as private


def test_dashboard_is_a_deferred_file(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path) -> None:
    answers = Answers()
    ask = interaction(2, {"name": "dashboard"}, ["777"])
    with httpx.Client(transport=httpx.MockTransport(answers)) as client:
        handle_interaction(conn, client, bundle, bots(bundle)[0], ask, NOW, data_dir=tmp_path)
    (_, deferred), (path, file) = answers.calls
    assert deferred == {"type": 5, "data": {"flags": 64}}
    assert path == "/api/v10/webhooks/app/itok" and file == {"multipart": True}


class FakeSocket:
    def __init__(self, incoming: list[dict[str, Any]], stop: threading.Event) -> None:
        self.incoming, self.sent, self.stop = incoming, [], stop

    def send(self, message: str) -> None:
        self.sent.append(json.loads(message))

    def recv(self, timeout: float | None = None) -> str:
        if not self.incoming:
            self.stop.set()
            raise TimeoutError
        return json.dumps(self.incoming.pop(0))

    def close(self) -> None:
        pass


def test_gateway_identifies_dispatches_and_resumes() -> None:
    stop = threading.Event()
    got: list[dict[str, Any]] = []
    ws = FakeSocket([
        {"op": 10, "d": {"heartbeat_interval": 41250}},
        {"op": 0, "s": 1, "t": "READY", "d": {"session_id": "s1", "resume_gateway_url": "wss://r.example.org",
                                              "application": {"id": "app"}, "user": {"username": "waldo"}}},
        {"op": 0, "s": 2, "t": "INTERACTION_CREATE", "d": {"id": "i1"}},
        {"op": 1},
        {"op": 7},
    ], stop)  # fmt: skip
    bot, session = Bot("tok", []), Session()
    assert run_session(ws, bot, session, got.append, stop) == "reconnect"
    assert ws.sent[0]["op"] == 2 and ws.sent[0]["d"]["intents"] == 0 and ws.sent[0]["d"]["token"] == "tok"
    assert ws.sent[1] == {"op": 1, "d": 2}  # the heartbeat the gateway asked for
    assert got == [{"id": "i1"}] and session.seq == 2 and bot.application_id == "app"
    assert (session.session_id, session.resume_url) == ("s1", "wss://r.example.org")
    again = FakeSocket([{"op": 10, "d": {"heartbeat_interval": 41250}}, {"op": 9, "d": False}], stop)
    assert run_session(again, bot, session, got.append, stop) == "invalid"
    assert again.sent[0] == {"op": 6, "d": {"token": "tok", "session_id": "s1", "seq": 2}}
    assert session.session_id is None  # not resumable: identify next time


def test_gateway_notices_a_dead_connection() -> None:
    stop = threading.Event()
    ticks = iter([0.0, 0.0, 100.0, 100.0, 200.0, 200.0, 300.0])
    ws = FakeSocket(
        [{"op": 10, "d": {"heartbeat_interval": 50000}}] + [{"op": 0, "s": None, "t": "X"}] * 5, stop
    )
    assert (
        run_session(ws, Bot("tok", []), Session(), lambda _: None, stop, clock=lambda: next(ticks))
        == "zombie"
    )
    assert [m["op"] for m in ws.sent] == [2, 1]  # identify, one heartbeat never acknowledged


def test_register_commands() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.url.path.endswith("/oauth2/applications/@me"):
            return httpx.Response(200, json={"id": "app"})
        if request.url.path.endswith("/channels/555"):
            return httpx.Response(200, json={"id": "555", "guild_id": "g1"})
        if request.method == "PUT":
            return httpx.Response(200, json=json.loads(request.content))
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert register_commands(client, channel(bot_token="t", channel_id="555"), apply=False) == ("g1", [])
        guild, names = register_commands(client, channel(bot_token="t", channel_id="555"), apply=True)
    assert guild == "g1" and "status" in names
    assert calls[-1] == "PUT /api/v10/applications/app/guilds/g1/commands"


def test_doctor_checks_the_bot() -> None:
    from waldo.doctor import check_discord

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/users/@me"):
            return httpx.Response(200, json={"username": "waldo"})
        return httpx.Response(200 if request.url.path.endswith("/555") else 403, json={"name": "cve"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        ok = check_discord(client, channel(bot_token="t", channel_id="555", actions_role_id="777"))
        hidden = check_discord(client, channel(bot_token="t", channel_id="556"))
    assert ok[0].status == "ok" and "bot waldo in #cve" in ok[0].text
    assert hidden[0].status == "fail" and "invite" in hidden[0].text


def test_findings_get_buttons_on_bot_channels(bundle: ConfigBundle) -> None:
    from test_notify import sample
    from waldo.actions import action_row
    from waldo.notify.outbox import render

    cve = bundle.channels.get("discord-critical")
    assert isinstance(cve, DiscordChannel) and cve.uses_bot
    payload = render(sample(), cve, actions=action_row(7, bundle))
    assert payload["components"][0]["components"][0]["custom_id"] == "w1:d:7"  # type: ignore[index]
