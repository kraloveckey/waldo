"""Bot commands (ADR-050)."""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from test_notify import ENV
from waldo.actions import poll_once
from waldo.commands import parse
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import TelegramChannel
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 11, 10, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "c.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def test_parse() -> None:
    assert parse("/status", "example_bot") == "status"
    assert parse("/status@Example_Bot please", "example_bot") == "status"
    assert parse("/status@other_bot", "example_bot") is None
    assert parse("hello /status", "example_bot") is None


def run(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path, text: str, user: int) -> list[Any]:
    channel = next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))
    channel = channel.model_copy(update={"actions_from": [7]})
    chat = {"id": channel.chat_id}
    message = {"message_id": 5, "chat": chat, "from": {"id": user}, "text": text, "message_thread_id": 15}
    calls: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        body = (
            json.loads(request.content) if request.headers.get("content-type") == "application/json" else None
        )
        calls.append((method, body if body is not None else request.content))
        if method == "getUpdates":
            first = sum(1 for m, _ in calls if m == "getUpdates") == 1
            return httpx.Response(
                200, json={"ok": True, "result": [{"update_id": 1, "message": message}] if first else []}
            )
        if method == "getMe":
            return httpx.Response(200, json={"ok": True, "result": {"username": "example_bot"}})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 9}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        poll_once(conn, client, bundle, "123:secret", [channel], 0, tmp_path)
    return calls


def test_status_answers_in_the_thread(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path) -> None:
    calls = run(conn, bundle, tmp_path, "/status", user=7)
    sent = [b for m, b in calls if m == "sendMessage"]
    assert len(sent) == 1 and sent[0]["text"].startswith("<b>📊 Status</b>")
    assert sent[0]["message_thread_id"] == 15 and "Overdue patches: <b>0</b>" in sent[0]["text"]


def test_dashboard_is_sent_as_a_file(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path) -> None:
    calls = run(conn, bundle, tmp_path, "/dashboard@example_bot", user=7)
    files = [b for m, b in calls if m == "sendDocument"]
    assert len(files) == 1 and b"dashboard.html" in files[0] and b"<!DOCTYPE html>" in files[0]


def test_strangers_get_nothing(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path) -> None:
    calls = run(conn, bundle, tmp_path, "/status", user=666)
    assert not [m for m, _ in calls if m in ("sendMessage", "sendDocument")]


# ---------------------------------------------------------------- ADR-063: more commands, the menu


def _threat(conn: sqlite3.Connection, key: str, title: str, cvss: float, maturity: str = "none") -> None:
    conn.execute(
        "INSERT INTO threats (key, title, cvss, exploit_maturity, first_seen, last_changed, fingerprint)"
        " VALUES (?, ?, ?, ?, '2026-12-01', '2026-12-01', 'f')",
        (key, title, cvss, maturity),
    )
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES (?, ?)", (key, key))


def test_parse_full() -> None:
    from waldo.commands import parse_full

    assert parse_full("/cve CVE-2026-1", "example_bot") == ("cve", "CVE-2026-1")
    assert parse_full("/find@example_bot  key cloak ", "example_bot") == ("find", "key cloak")
    assert parse_full("/menu", None) == ("menu", "")


def test_cve_without_finding_and_unknown(
    conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path
) -> None:
    _threat(conn, "CVE-2026-1111", "Example RCE", 9.8, "weaponized")
    conn.execute(
        "INSERT INTO refs (threat_key, url, type, source_id, first_seen, verified)"
        " VALUES ('CVE-2026-1111', 'https://github.com/rapid7/metasploit-framework/blob/master/m.rb',"
        " 'exploit', 'metasploit', '2026-12-01', 1)"
    )
    conn.commit()
    sent = [b for m, b in run(conn, bundle, tmp_path, "/cve cve-2026-1111", user=7) if m == "sendMessage"]
    assert (
        "Example RCE" in sent[0]["text"]
        and "CVSS 9.8" in sent[0]["text"]
        and "Not matched" in sent[0]["text"]
    )
    labels = [b["text"] for row in sent[0]["reply_markup"]["inline_keyboard"] for b in row]
    assert labels == ["NVD", "Metasploit module"]
    unknown = [b for m, b in run(conn, bundle, tmp_path, "/cve CVE-2026-99999", user=7) if m == "sendMessage"]
    assert unknown[0]["text"] == "No record of CVE-2026-99999 yet."
    usage = [b for m, b in run(conn, bundle, tmp_path, "/cve hello", user=7) if m == "sendMessage"]
    assert usage[0]["text"].startswith("Usage: /cve")


def test_find_lists_open_findings_with_buttons(
    conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path
) -> None:
    _threat(conn, "CVE-2026-2222", "Keycloak auth bypass", 8.1)
    _threat(conn, "CVE-2026-3333", "Keycloak XSS", 5.4)
    for i, key in enumerate(("CVE-2026-2222", "CVE-2026-3333"), start=1):
        conn.execute(
            "INSERT INTO findings (id, threat_key, watch_id, domain, level, state, created_at, updated_at)"
            " VALUES (?, ?, 'keycloak', 'security', ?, ?, '2026-12-01', '2026-12-01')",
            (i, key, 3 if i == 1 else 2, "notified" if i == 1 else "acked"),
        )
    conn.commit()
    sent = [b for m, b in run(conn, bundle, tmp_path, "/find keycloak", user=7) if m == "sendMessage"]
    assert "1 open finding" in sent[0]["text"] and "CVE-2026-2222" in sent[0]["text"]
    assert "CVE-2026-3333" not in sent[0]["text"]  # acked
    assert sent[0]["reply_markup"]["inline_keyboard"] == [
        [{"text": "CVE-2026-2222", "callback_data": "c:CVE-2026-2222"}]
    ]


def test_fleet_only_in_private_topics(conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path) -> None:
    from waldo.commands import ref_for, reply_for

    channel = next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))
    channel = channel.model_copy(update={"topics": {"digest": "12", "environment": "21"}})
    rules = bundle.rules.model_copy(update={"environment_channels": ["tg-security:environment"]})
    split = dataclasses.replace(bundle, rules=rules)
    wazuh = channel.topics["environment"]
    assert ref_for(channel, wazuh) == "tg-security:environment" and ref_for(channel, None) == "tg-security"
    refused = reply_for(conn, split, channel, channel.topics["digest"], "fleet", "", NOW)
    assert refused is not None and "only in private topics" in refused["text"]
    allowed = reply_for(conn, split, channel, wazuh, "fleet", "", NOW)
    assert allowed is not None and "only in private" not in allowed["text"]
    direct = reply_for(conn, split, channel, None, "fleet", "", NOW, "private")  # a one-to-one chat
    assert direct is not None and "only in private" not in direct["text"]


def test_menu_buttons_edit_the_message(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    from waldo.actions import handle

    channel = next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))
    calls: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path.rsplit("/", 1)[-1], json.loads(request.content)))
        return httpx.Response(200, json={"ok": True, "result": {}})

    message = {"message_id": 40, "chat": {"id": channel.chat_id}, "message_thread_id": 15}
    update = {"callback_query": {"id": "q1", "from": {"id": 7}, "message": message, "data": "m:status"}}
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        handle(conn, client, bundle, "123:secret", [channel], update, NOW)
    methods = [m for m, _ in calls]
    assert methods == ["answerCallbackQuery", "editMessageText"]
    edit = calls[1][1]
    assert edit["message_id"] == 40 and edit["text"].startswith("<b>📊 Status</b>")
    assert edit["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "m:menu"


def test_intel_line_sums_up_exploitation_and_detection(tmp_path: Path, config_dir: Path) -> None:
    from test_actions import threat
    from waldo.commands import intel_line
    from waldo.config.loader import load_config
    from waldo.store import connect, migrate

    bundle = load_config(config_dir, env={}).bundle
    assert bundle is not None
    conn = connect(tmp_path / "i.db")
    migrate(conn)
    threat(conn, "CVE-2026-1000", kev=True)
    conn.execute("UPDATE threats SET epss = 0.71, epss_percentile = 0.995 WHERE key = 'CVE-2026-1000'")
    conn.execute("INSERT INTO events (id, source_id, kind, title, collected_at, summary)"
                 " VALUES ('e1', 'euvd', 'intel', 't', '2026-12-18', 'Exploited: ENISA EUVD.')")  # fmt: skip
    conn.execute("INSERT INTO event_threats (event_id, threat_key) VALUES ('e1', 'CVE-2026-1000')")
    refs = [("https://e/1", "poc", 0, "x"), ("https://e/2", "scanner", 1, "Nuclei"),
            ("https://e/3", "scanner", 0, "Sigma rule: a.yml")]  # fmt: skip
    insert = ("INSERT INTO refs (threat_key, url, type, source_id, verified, title, first_seen)"
              " VALUES ('CVE-2026-1000', ?, ?, 's', ?, ?, '2026-12-18')")  # fmt: skip
    conn.executemany(insert, refs)
    assert intel_line(conn, bundle, "CVE-2026-1000") == (
        "exploited: CISA KEV, ENISA EUVD | EPSS 71% (top 1%) | ready-made exploits 1 | PoCs 1 | Sigma rules 1"
    )
    assert intel_line(conn, bundle, "CVE-2026-9999") == ""
    conn.close()
