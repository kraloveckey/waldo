"""Telegram buttons (ADR-037), patch reminders, the weekly report and suggestions (ADR-038)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from conftest import replace_in
from test_notify import ENV, FakeApis
from waldo import reports
from waldo.actions import action_row, apply, handle, muted, parse, poll_once
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import TelegramChannel, WatchItem
from waldo.core.models import Level
from waldo.notify.message import Message
from waldo.notify.render import telegram_payload
from waldo.reports import overdue_findings, report_text, suggest, suggestion_parts, week_of
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 14, 7, 0, tzinfo=UTC)  # Monday 09:00 in Kyiv


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "a.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "escalation:\n",
               "weekly_report:\n  channels: [tg-security:digest]\n\nescalation:\n")  # fmt: skip
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def threat(conn: sqlite3.Connection, key: str, *, kev: bool = False, kev_added: str | None = None) -> None:
    conn.execute(
        "INSERT INTO threats (key, title, kev, kev_added_at, first_seen, last_changed, fingerprint)"
        " VALUES (?, ?, ?, ?, '2026-12-01', '2026-12-01', 'x')",
        (key, f"Bug in {key}", int(kev), kev_added),
    )
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES (?, ?)", (key, key))


def finding(conn: sqlite3.Connection, key: str, watch: str, level: Level, age_days: int, *,
            state: str = "notified", origin: str = "live") -> int:  # fmt: skip
    created = (NOW - timedelta(days=age_days)).isoformat()
    cur = conn.execute(
        "INSERT INTO findings (threat_key, watch_id, domain, level, state, created_at, updated_at, origin)"
        " VALUES (?, ?, 'security', ?, ?, ?, ?, ?)",
        (key, watch, int(level), state, created, created, origin),
    )
    return int(cur.lastrowid or 0)


# ---------------------------------------------------------------- buttons


def test_callback_data_is_small_and_strict(bundle: ConfigBundle) -> None:
    row = action_row(123456, bundle)
    assert [b["text"] for b in row] == ["✅ Done", "💤 Snooze 7d", "🔇 Mute 30d"]
    assert all(len(b["callback_data"].encode()) <= 64 for b in row)
    assert parse("w1:d:42") == ("done", 42)
    assert parse("w1:x") is None and parse("w1:d:1;DROP") is None and parse("other:d:1") is None


def test_buttons_go_under_the_links() -> None:
    msg = Message(finding_id=7, key="CVE-2026-1", level=Level.HIGH, title="t", watch_id="w", watch_name="W")
    payload = telegram_payload(msg, actions=[{"text": "✅ Done", "callback_data": "w1:d:7"}])
    assert payload["reply_markup"]["inline_keyboard"][-1] == [{"text": "✅ Done", "callback_data": "w1:d:7"}]


def test_done_snooze_mute_and_undo(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    threat(conn, "CVE-2026-1")
    fid = finding(conn, "CVE-2026-1", "keycloak", Level.HIGH, 1)
    conn.execute("INSERT INTO notifications (finding_id, channel_ref, mode, idempotency_key, created_at)"
                 " VALUES (?, 'tg-security:critical', 'instant', 'k1', ?)",
                 (fid, NOW.isoformat()))  # fmt: skip
    done = apply(conn, bundle, "done", fid, "@vlad", NOW)
    assert done.answer == "Marked as done" and done.row is not None and "@vlad" in done.row[0]["text"]
    assert tuple(conn.execute("SELECT state, acked_by FROM findings").fetchone()) == ("acked", "@vlad")
    assert conn.execute("SELECT status FROM notifications").fetchone()[0] == "dropped"
    apply(conn, bundle, "snooze", fid, "@vlad", NOW)
    assert conn.execute("SELECT snooze_until FROM findings").fetchone()[0].startswith("2026-12-21")
    apply(conn, bundle, "mute", fid, "@vlad", NOW)
    assert muted(conn, NOW) == {"keycloak"} and muted(conn, NOW + timedelta(days=31)) == set()
    undo = apply(conn, bundle, "undo", fid, "@vlad", NOW)
    assert undo.row == action_row(fid, bundle)
    assert tuple(conn.execute("SELECT state, acked_at, snooze_until FROM findings").fetchone()) == (
        "notified",
        None,
        None,
    )
    assert muted(conn, NOW) == set()
    assert apply(conn, bundle, "done", 999, "x", NOW).row is None  # unknown id


def _callback(chat: str, user: int, data: str) -> dict[str, Any]:
    links = [[{"text": "NVD", "url": "https://nvd.nist.gov/x"}]]
    mine = [{"text": "✅ Done", "callback_data": data}]
    return {"update_id": 5, "callback_query": {
        "id": "q1", "from": {"id": user, "username": "vlad"}, "data": data,
        "message": {"message_id": 77, "chat": {"id": int(chat)},
                    "reply_markup": {"inline_keyboard": [*links, mine]}},
    }}  # fmt: skip


def test_handle_checks_the_chat_and_user(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    threat(conn, "CVE-2026-1")
    fid = finding(conn, "CVE-2026-1", "keycloak", Level.HIGH, 1)
    channel = next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))
    apis = FakeApis()
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        handle(conn, client, bundle, "123:secret", [channel], _callback("-999", 1, f"w1:d:{fid}"), NOW)
        assert apis.requests[-1][1] == {"callback_query_id": "q1", "text": "Not allowed"}
        assert conn.execute("SELECT state FROM findings").fetchone()[0] == "notified"
        handle(conn, client, bundle, "123:secret", [channel], _callback("-1001", 1, f"w1:d:{fid}"), NOW)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "acked"
    answer, edit = apis.requests[-2][1], apis.requests[-1][1]
    assert answer == {"callback_query_id": "q1", "text": "Marked as done"}
    rows = edit["reply_markup"]["inline_keyboard"]
    assert rows[0] == [{"text": "NVD", "url": "https://nvd.nist.gov/x"}]  # the links stay
    assert rows[-1][0]["text"] == "✅ Done · @vlad" and rows[-1][1]["callback_data"] == f"w1:u:{fid}"
    only_me = channel.model_copy(update={"actions_from": [42]})
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        handle(conn, client, bundle, "123:secret", [only_me], _callback("-1001", 1, f"w1:u:{fid}"), NOW)
    assert apis.requests[-1][1]["text"] == "Not allowed"


def test_poll_keeps_offset_and_chats(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    sent: list[dict[str, Any]] = []
    update = {"update_id": 41, "message": {"chat": {"id": -1001, "title": "Sec", "type": "supergroup",
              "is_forum": True}, "message_thread_id": 15, "is_topic_message": True,
              "reply_to_message": {"forum_topic_created": {"name": "Wazuh"}}}}  # fmt: skip

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": [update] if len(sent) == 1 else []})

    channel = next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert poll_once(conn, client, bundle, "123:secret", [channel], 0) == 1
        assert poll_once(conn, client, bundle, "123:secret", [channel], 0) == 0
    assert sent[0]["offset"] == 0 and sent[1]["offset"] == 42
    assert sent[0]["allowed_updates"] == ["callback_query", "message"]
    seen = json.loads(conn.execute("SELECT value FROM meta WHERE key = 'telegram.seen'").fetchone()[0])
    assert seen["-1001"]["topics"] == {"15": "Wazuh"}


# ---------------------------------------------------------------- reminders


def test_overdue_findings(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4", "CVE-2026-5", "CVE-2026-6"):
        threat(conn, key)
    threat(conn, "CVE-2026-7", kev=True)
    late = finding(conn, "CVE-2026-1", "keycloak", Level.HIGH, 10)  # SLA 7d: 3 days over
    finding(conn, "CVE-2026-2", "keycloak", Level.HIGH, 3)  # within the SLA
    finding(conn, "CVE-2026-3", "keycloak", Level.MEDIUM, 40)  # below min_level
    finding(conn, "CVE-2026-4", "keycloak", Level.HIGH, 10, state="acked")
    finding(conn, "CVE-2026-5", "keycloak", Level.HIGH, 10, origin="seed")
    snoozed = finding(conn, "CVE-2026-6", "keycloak", Level.HIGH, 10)
    conn.execute(
        "UPDATE findings SET snooze_until = ? WHERE id = ?", ((NOW + timedelta(days=1)).isoformat(), snoozed)
    )
    kev = finding(conn, "CVE-2026-7", "keycloak", Level.HIGH, 2)  # within the SLA, but CISA's date passed
    monkeypatch.setattr(reports, "kev_due", lambda conn, key: date(2026, 12, 10))
    items = overdue_findings(conn, bundle, NOW)
    assert [(o.finding_id, o.days, o.kev) for o in items] == [(late, 3, False), (kev, 2, True)]
    apply(conn, bundle, "mute", late, "x", NOW)
    assert [o.finding_id for o in overdue_findings(conn, bundle, NOW)] == []  # the mute covers the item


def test_weekly_report_text(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    threat(conn, "CVE-2026-1")
    threat(conn, "CVE-2026-2")
    finding(conn, "CVE-2026-1", "keycloak", Level.HIGH, 10)
    done = finding(conn, "CVE-2026-2", "keycloak", Level.CRITICAL, 2)
    apply(conn, bundle, "done", done, "x", NOW - timedelta(days=1))
    conn.execute("INSERT INTO sources_state (source_id, last_ok_at, last_error_at) VALUES"
                 " ('nvd', '2026-12-10T00:00:00+00:00', '2026-12-13T00:00:00+00:00')")  # fmt: skip
    text = report_text(week_of(conn, bundle, NOW), NOW.date())
    assert text.startswith("<b>📊 Weekly report | Mon 14 Dec</b>")
    assert "🆕 <b>Found this week:</b> 🔴 1 critical" in text
    assert "✅ <b>Marked done:</b> 1 | ⏰ <b>Overdue:</b> 1" in text
    assert "keycloak – 3 days over | due 11 Dec | #1" in text
    assert "failing: nvd (last ok 2026-12-10)" in text


# ---------------------------------------------------------------- suggestions


def test_suggestions_are_valid_watch_items(conn: sqlite3.Connection, bundle: ConfigBundle,
                                           monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    products = {
        "CVE-2026-10": ("Red Hat", "OpenShift Container Platform", ["redhat:openshift"]),  # a watched vendor
        "CVE-2026-11": ("Acme", "Widget Server", []),
        "CVE-2026-12": ("Acme", "Widget Server", ["acme:widget_server"]),
        "CVE-2026-13": ("Keycloak", "Keycloak", []),  # already watched: no suggestion
    }
    for key in products:
        threat(conn, key, kev=True, kev_added="2026-12-01")
    threat(conn, "CVE-2020-1", kev=True, kev_added="2021-01-01")  # too old
    monkeypatch.setattr(reports, "_vendor_product", lambda conn, key: products.get(key))
    tips = suggest(conn, bundle, NOW)
    assert [(t.angle, t.name) for t in tips] == [
        ("vendor", "Red Hat OpenShift Container Platform"),
        ("kev", "Acme Widget Server"),
    ]
    acme = tips[1]
    assert acme.why == "2 CVEs in CISA KEV in 30 days (CVE-2026-11, CVE-2026-12)" and acme.cpes == [
        "acme:widget_server"
    ]
    for tip in tips:
        WatchItem.model_validate(yaml.safe_load(tip.yaml())[0])  # paste-ready
    parts = suggestion_parts(tips)
    assert len(parts) == 1
    text = parts[0]
    assert (
        text is not None
        and '<pre><code class="language-yaml">' in text
        and "<code>kev:acme:widget server</code>" in text
    )
    reports.dismiss(conn, acme.key, NOW)
    assert [t.name for t in suggest(conn, bundle, NOW)] == ["Red Hat OpenShift Container Platform"]


def test_weekly_report_schedule_and_send(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    apis = FakeApis()
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        assert not reports.run_weekly_report(
            conn, client, bundle, NOW, sleep=lambda _: None
        )  # starts the schedule
        assert not reports.run_weekly_report(conn, client, bundle, NOW, sleep=lambda _: None)
        assert apis.requests == []
        later = NOW + timedelta(days=7)
        assert reports.run_weekly_report(conn, client, bundle, later, sleep=lambda _: None)
        assert reports.run_weekly_report(conn, client, bundle, later, force=True, sleep=lambda _: None)
    texts = [b["text"] for b in apis.to("api.telegram.org")]
    assert len(texts) == 2 and all(t.startswith("<b>📊 Weekly report") for t in texts)
    assert apis.to("api.telegram.org")[0]["message_thread_id"] == 12


def test_package_families_and_kernels() -> None:
    from waldo.fleet import KERNEL_PACKAGE, family

    assert {family(n) for n in ("python3-pip", "pip")} == {"pip"}
    assert family("libde265-0") == "libde265" and family("imagemagick-6-common") == "imagemagick"
    assert family("libxml2") == "libxml2"
    assert KERNEL_PACKAGE.match("linux-image-6.8.0-155-generic") and not KERNEL_PACKAGE.match("lxd")


def test_long_suggestions_are_split(conn: sqlite3.Connection) -> None:
    tips = [reports.Suggestion(f"kev:v{i}:p{i}", "kev", f"Vendor{i} Product{i}", "x" * 300,
                               vendor=f"Vendor{i}", product=f"Product{i}") for i in range(30)]  # fmt: skip
    parts = suggestion_parts(tips)
    assert len(parts) > 1 and all(len(p) <= 3900 for p in parts)
    assert (
        parts[1].startswith("<b>💡 Watchlist suggestions (2/") and sum(p.count("<pre>") for p in parts) == 30
    )


def test_old_kev_date_counts_from_the_finding(bundle: ConfigBundle) -> None:
    since = datetime(2026, 12, 10, tzinfo=UTC)
    assert reports.deadline(bundle, Level.HIGH, since, date(2022, 5, 3)) == date(2026, 12, 10)
    assert reports.deadline(bundle, Level.HIGH, since, date(2026, 12, 12)) == date(2026, 12, 12)
    assert reports.deadline(bundle, Level.HIGH, since, None) == date(2026, 12, 17)
