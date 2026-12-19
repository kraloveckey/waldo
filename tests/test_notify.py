"""Message rendering, routing, delivery and escalation over mocked Telegram and Discord APIs."""

import dataclasses
import json
import sqlite3
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from test_pipeline import NOW, cve_event, kev_event, store
from waldo.cli import app
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import QuietHours
from waldo.core.models import CvssScore, Level, Reference
from waldo.notify.message import Link, Message, build_message
from waldo.notify.outbox import dry_run, quiet_until, run_outbox
from waldo.notify.render import discord_payload, telegram_payload, telegram_text
from waldo.pipeline import process
from waldo.store import connect, migrate

ENV = {
    "TELEGRAM_BOT_TOKEN": "123:secret",
    "TELEGRAM_CHAT_ID": "-1001",
    "TG_TOPIC_CRITICAL": "11",
    "TG_TOPIC_DIGEST": "12",
    "TG_TOPIC_RELEASES": "13",
    "DISCORD_BOT_TOKEN": "bot-secret",
    "DISCORD_CHANNEL_CRITICAL": "555",
    "DISCORD_ROLE_SECOPS": "777",
}
NIGHT = datetime(2026, 11, 23, 20, 30, tzinfo=UTC)  # 22:30 in Kyiv, inside quiet hours


class FakeApis:
    """Records requests; answers like Telegram and Discord, or with a prepared failure."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.fail: Callable[[httpx.Request], httpx.Response | None] = lambda _: None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.requests.append((request.url.host, body))
        failure = self.fail(request)
        if failure is not None:
            return failure
        if request.url.host == "api.telegram.org":
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 100 + len(self.requests)}})
        return httpx.Response(200, json={"id": f"d{len(self.requests)}"})

    def to(self, host: str) -> list[dict[str, Any]]:
        return [body for h, body in self.requests if h == host]


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None
    return result.bundle


@pytest.fixture
def apis() -> FakeApis:
    return FakeApis()


@pytest.fixture
def client(apis: FakeApis) -> Iterator[httpx.Client]:
    with httpx.Client(transport=httpx.MockTransport(apis)) as c:
        yield c


def no_sleep(_: float) -> None:
    pass


def live_fortinet(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)  # seed
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    cvss = [CvssScore(source="cna", version="3.1", score=7.5, vector=vector)]
    event = cve_event("CVE-2026-0020", "Fortinet", "FortiOS", cvss=cvss)
    store(conn, event.model_copy(update={"cwes": ["CWE-122"]}))
    process(conn, bundle, now=NOW)  # live HIGH


def statuses(conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
    rows = conn.execute("SELECT channel_ref, mode, status FROM notifications ORDER BY id").fetchall()
    return [tuple(r) for r in rows]


# ---------------------------------------------------------------- rendering


def sample(**extra: Any) -> Message:
    base: dict[str, Any] = {
        "finding_id": 1, "key": "CVE-2026-0001", "level": Level.CRITICAL,
        "title": "Acme <b>pwn</b> @everyone",
        "watch_id": "acme", "watch_name": "Acme", "what": "x" * 5000, "reasons": ["in KEV"],
        "primary": Link("Advisory", "https://acme.example/a?x=1&y=2"),
        "links": [Link("CVE", "https://www.cve.org/CVERecord?id=CVE-2026-0001")],
    }  # fmt: skip
    return Message(**(base | extra))


def test_telegram_escapes_and_fits() -> None:
    payload = telegram_payload(sample())
    assert len(payload["text"]) <= 4096
    assert "<b>pwn</b>" not in payload["text"] and "&lt;b&gt;pwn&lt;/b&gt;" in payload["text"]
    poc = Link("PoC", "https://github.com/x/y?a=1&b=2")
    with_poc = telegram_payload(sample(what="short", exploits=[poc]))
    first_row = with_poc["reply_markup"]["inline_keyboard"][0]
    assert first_row[1] == {"text": "⚠️ PoC: x/y", "url": poc.url}  # beside the primary link
    rows = payload["reply_markup"]["inline_keyboard"]
    assert rows[0] == [{"text": "📄 Advisory", "url": "https://acme.example/a?x=1&y=2"}]
    assert [b["text"] for b in rows[1]] == ["🔖 CVE"]
    assert payload["link_preview_options"] == {"is_disabled": True}


def test_discord_never_pings_and_respects_limits() -> None:
    payload = discord_payload(sample(), username="Waldo")
    assert payload["allowed_mentions"] == {"parse": []}
    embed = payload["embeds"][0]
    assert "@everyone" not in json.dumps(payload).replace("@​everyone", "")
    assert len(embed["title"]) <= 256 and len(embed["description"]) <= 4096
    with_role = discord_payload(sample(), username="Waldo", role_id="777")
    assert with_role["allowed_mentions"] == {"parse": [], "roles": ["777"]}
    assert with_role["content"].startswith("<@&777>")


# ---------------------------------------------------------------- routing and delivery


def test_quiet_hours_window() -> None:
    quiet = QuietHours.model_validate({"from": "21:00", "to": "08:00", "allow": ["CRITICAL"]})
    assert quiet_until(quiet, "Europe/Kyiv", NOW) is None
    assert quiet_until(quiet, "Europe/Kyiv", NIGHT) == datetime(2026, 11, 24, 6, 0, tzinfo=UTC)


def test_seed_findings_are_never_sent(
    conn: sqlite3.Connection, bundle: ConfigBundle, client: httpx.Client, apis: FakeApis
) -> None:
    store(conn, kev_event("CVE-2026-0042", "Fortinet", "FortiOS"))
    process(conn, bundle, now=NOW)
    report = run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    assert report.queued == 0 and apis.requests == []


def test_live_high_goes_to_telegram_topic_and_discord_once(
    conn: sqlite3.Connection, bundle: ConfigBundle, client: httpx.Client, apis: FakeApis
) -> None:
    live_fortinet(conn, bundle)
    report = run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    assert report.sent == 2 and report.failed == 0
    (tg,) = apis.to("api.telegram.org")
    assert tg["chat_id"] == "-1001" and tg["message_thread_id"] == 11 and "CVE-2026-0020" in tg["text"]
    (dc,) = apis.to("discord.com")
    assert dc["allowed_mentions"] == {"parse": []}, "role mention is for CRITICAL only"
    row = conn.execute(
        "SELECT state, notified_level FROM findings WHERE threat_key = 'CVE-2026-0020'"
    ).fetchone()
    assert (row[0], Level(row[1])) == ("notified", Level.HIGH)
    # the next cycle sends nothing again
    again = run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    assert again.queued == 0 and again.sent == 0 and len(apis.requests) == 2


def test_escalation_replies_to_the_first_message(
    conn: sqlite3.Connection, bundle: ConfigBundle, client: httpx.Client, apis: FakeApis
) -> None:
    live_fortinet(conn, bundle)
    run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    first_id = conn.execute(
        "SELECT external_id FROM notifications WHERE channel_ref = 'tg-security:critical'"
    )
    first = first_id.fetchone()[0]
    store(conn, kev_event("CVE-2026-0020", "Fortinet", "FortiOS"))
    process(conn, bundle, now=NOW)  # → CRITICAL, state updated
    report = run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    assert report.sent == 2
    assert report.skipped_channels == {"email-security": "smtp.host not set"}
    tg = apis.to("api.telegram.org")[-1]
    assert tg["reply_parameters"]["message_id"] == int(first)
    assert "HIGH" in tg["text"] and "CRITICAL" in tg["text"]
    dc = apis.to("discord.com")[-1]
    assert dc["allowed_mentions"] == {"parse": [], "roles": ["777"]}


def test_quiet_hours_delay_high_but_not_critical(
    conn: sqlite3.Connection, bundle: ConfigBundle, client: httpx.Client, apis: FakeApis
) -> None:
    live_fortinet(conn, bundle)
    report = run_outbox(conn, client, bundle, now=NIGHT, sleep=no_sleep)
    assert report.queued == 2 and report.sent == 0 and apis.requests == []
    morning = datetime(2026, 11, 24, 6, 1, tzinfo=UTC)
    assert run_outbox(conn, client, bundle, now=morning, sleep=no_sleep).sent == 2


def test_rate_limit_retries_and_bad_request_fails(
    conn: sqlite3.Connection, bundle: ConfigBundle, client: httpx.Client, apis: FakeApis
) -> None:
    live_fortinet(conn, bundle)

    def fail(request: httpx.Request) -> httpx.Response | None:
        if request.url.host == "api.telegram.org":
            return httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 7}})
        return httpx.Response(400, json={"message": "Invalid Form Body"})

    apis.fail = fail
    report = run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep)
    assert (report.sent, report.retrying, report.failed) == (0, 1, 1)
    assert statuses(conn) == [
        ("tg-security:critical", "instant", "pending"),
        ("discord-critical", "instant", "failed"),
    ]
    query = "SELECT last_error FROM notifications WHERE channel_ref = 'discord-critical'"
    error = conn.execute(query).fetchone()[0]
    assert "webhooks" not in error and "secret" not in error, "errors never carry URLs or tokens"
    apis.fail = lambda _: None
    assert run_outbox(conn, client, bundle, now=NOW, sleep=no_sleep).sent == 0, "not due yet"
    later = datetime(2026, 11, 23, 12, 0, 8, tzinfo=UTC)
    assert run_outbox(conn, client, bundle, now=later, sleep=no_sleep).sent == 1


def test_unconfigured_channels_are_skipped(
    conn: sqlite3.Connection, config_dir: Path, client: httpx.Client, apis: FakeApis
) -> None:
    env = {"DISCORD_BOT_TOKEN": "bot-secret", "DISCORD_CHANNEL_CRITICAL": "555"}
    result = load_config(config_dir, env=env)
    assert result.bundle is not None
    live_fortinet(conn, result.bundle)
    report = run_outbox(conn, client, result.bundle, now=NOW, sleep=no_sleep)
    assert report.sent == 1 and "tg-security" in report.skipped_channels
    assert [h for h, _ in apis.requests] == ["discord.com"]


def test_dry_run_writes_files_and_touches_nothing(
    conn: sqlite3.Connection, bundle: ConfigBundle, tmp_path: Path
) -> None:
    live_fortinet(conn, bundle)
    report = dry_run(conn, bundle, tmp_path / "dry", now=NOW)
    names = sorted(p.name for p in report.files)
    assert names == [
        "HIGH-CVE-2026-0020-discord-critical-instant.json",
        "HIGH-CVE-2026-0020-tg-security_critical-instant.html",
        "HIGH-CVE-2026-0020-tg-security_critical-instant.json",
    ]
    assert statuses(conn) == []


def test_build_message_for_live_finding(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    live_fortinet(conn, bundle)
    finding = conn.execute("SELECT id FROM findings WHERE threat_key = 'CVE-2026-0020'").fetchone()[0]
    message = build_message(conn, finding, bundle)
    assert (message.key, message.level, message.watch_id) == ("CVE-2026-0020", Level.HIGH, "fortinet")
    assert message.escalated_from is None
    assert message.attack == "network | no auth | no user action"
    assert message.cwe == "CWE-122 heap overflow"


# ---------------------------------------------------------------- CLI


def test_telegram_discover_lists_topics(monkeypatch: pytest.MonkeyPatch) -> None:
    updates = [
        {"message": {"chat": {"id": -1001, "title": "SecOps", "type": "supergroup", "is_forum": True},
                     "message_thread_id": 11, "is_topic_message": True,
                     "reply_to_message": {"forum_topic_created": {"name": "Critical"}}}},
        {"message": {"chat": {"id": 5, "username": "me", "type": "private"}}},
    ]  # fmt: skip

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/getUpdates")
        return httpx.Response(200, json={"ok": True, "result": updates})

    monkeypatch.setattr(
        "waldo.runner.make_client", lambda: httpx.Client(transport=httpx.MockTransport(handler))
    )
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:secret")
    result = CliRunner().invoke(app, ["telegram", "discover"])
    assert result.exit_code == 0, result.output
    assert "chat -1001  SecOps  (supergroup, topics on)" in result.output
    assert "topic 11     Critical" in result.output
    assert "secret" not in result.output


def test_links_from_one_host_are_collapsed(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    refs = [
        Reference(url=f"https://git.kernel.org/stable/c/{n}", type="patch", source_id="cvelist")
        for n in "abc"
    ]
    store(conn, kev_event("CVE-2026-0050", "Linux", "Kernel").model_copy(update={"references": refs}))
    process(conn, bundle, now=NOW)
    finding = conn.execute("SELECT id FROM findings WHERE threat_key = 'CVE-2026-0050'").fetchone()[0]
    message = build_message(conn, finding, bundle)
    labels = [link.label for link in [message.primary, *message.links] if link]
    assert labels.count("Patch (git.kernel.org) (+2 more)") == 1 and not any(
        x == "Patch (git.kernel.org)" for x in labels
    )


def test_discord_link_labels_have_no_escaped_brackets() -> None:
    message = sample(what="short", links=[Link("Patch (msrc.microsoft.com)", "https://msrc.microsoft.com/x")])
    text = json.dumps(discord_payload(message, username="Waldo"), ensure_ascii=False)
    assert "[Patch msrc.microsoft.com](https://msrc.microsoft.com/x)" in text
    assert "\\\\(" not in text


def test_layout_order_and_signal() -> None:
    from datetime import date

    msg = sample(
        what="Long advisory text.", kev_added="2026-11-20", ransomware=True, cvss="9.8 (cna v3.1)", epss=0.5,
        affected=["FortiOS >= 7.2.0, < 7.2.7"], fixed_in=["7.2.7"], patch_by=date(2026, 11, 27), sla="72h",
        reasons=["in KEV"], tags=["business-critical", "internet-facing"], sources=["kev"],
        title="Acme-services: heap overflow", published="2026-11-20",
        attack="network | no auth | no user action", cwe="CWE-122 heap overflow",
    )  # fmt: skip
    text = telegram_text(msg, today=date(2026, 11, 24))
    blocks = text.split("\n\n")
    # repeated product prefix removed; the CVE says it is news
    assert blocks[0] == "🚨 <b>CRITICAL | Acme</b>\nHeap overflow"
    assert blocks[1].splitlines() == [
        "🆕 <b>New CVE</b> | published Fri 20 Nov",
        "🔖 <code>CVE-2026-0001</code>",
        "📊 <b>CVSS</b> 9.8 | <b>EPSS</b> 50%",
        "🔥 <b>Exploited in the wild + ransomware</b>",
        "🌐 <b>Attack:</b> network | no auth | no user action",
        "🧬 <b>Type:</b> CWE-122 heap overflow",
        "⏰ <b>Patch by:</b> Fri 27 Nov | in 3 days",
    ]
    assert blocks[2].splitlines() == [  # one affected entry: on the label line
        "📦 <b>Affected:</b> FortiOS &gt;= 7.2.0, &lt; 7.2.7",
        "✅ <b>Fixed in:</b> 7.2.7",
    ]
    two = telegram_text(dataclasses.replace(msg, affected=["A 1", "B 2"]), today=date(2026, 11, 24))
    assert "📦 <b>Affected</b>\n• A 1\n• B 2" in two
    assert blocks[3] == "🎯 <b>Priority:</b> business-critical | internet-facing"
    assert blocks[4].startswith("<blockquote expandable>")
    assert "level:" not in text and "Waldo #" not in text
    overdue = telegram_text(msg, today=date(2026, 11, 30))
    assert "⏰ <b>Overdue since:</b> Fri 27 Nov | 3 days overdue" in overdue

    embed = discord_payload(
        msg, username="Waldo", icon_url="https://example.com/logo.png", today=date(2026, 11, 24)
    )["embeds"][0]
    assert embed["author"]["name"] == "🚨 CRITICAL | Acme" and embed["title"] == "Heap overflow"
    assert embed["footer"] == {"text": "Waldo", "icon_url": "https://example.com/logo.png"}
    assert embed["description"] == "🆕 **New CVE** | published Fri 20 Nov\n\nLong advisory text."
    grid = [(f["name"], f["value"]) for f in embed["fields"] if f["inline"]]
    assert grid == [
        ("🔖 CVE", "`CVE-2026-0001`"),
        ("📊 CVSS", "9.8"),
        ("📈 EPSS", "50%"),
        ("🔥 Exploit", "Exploited in the wild + ransomware"),
        ("⏰ Patch by", "**Fri 27 Nov**\nin 3 days"),
        ("🎯 Priority", "business-critical\ninternet-facing"),
        ("🌐 Attack", "network\nno auth\nno user action"),
        ("🧬 Type", "CWE-122 heap overflow"),
        ("📅 Published", "Fri 20 Nov"),
    ]
    wide = {f["name"]: f["value"] for f in embed["fields"] if not f["inline"]}
    assert wide["📦 Affected"] == "• FortiOS >= 7.2.0, < 7.2.7\n✅ **Fixed in:** 7.2.7"
    assert wide["\u200b"].startswith("🔗 **Links:** 📄 [Advisory](https://acme.example/a?x=1&y=2) | 🔖 [CVE]")


def test_attack_from_vector_and_cwe() -> None:
    from waldo.notify.message import attack_from_vector, cwe_text

    assert (
        attack_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        == "network | no auth | no user action"
    )
    assert (
        attack_from_vector("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:A/VC:H") == "local | low privileges | user action"
    )
    assert attack_from_vector(None) is None
    assert cwe_text(["CWE-94", "CWE-20"]) == "CWE-94 code injection"
    assert cwe_text(["CWE-9999"]) == "CWE-9999"


def test_signal_priority() -> None:
    assert sample(exploit="poc").signal == "Public PoC available"
    assert sample(epss=0.2).signal == "Likely to be exploited · EPSS 20%"
    assert sample(epss=0.01).signal is None


def test_title_and_action_cleanup() -> None:
    from waldo.notify.message import _short_action, clean_title

    assert (
        clean_title("Keycloak-services: keycloak-services: deny bypass") == "Keycloak-services: deny bypass"
    )
    assert clean_title("Gimp: integer overflow") == "Gimp: integer overflow"
    assert _short_action("Apply mitigations per vendor instructions, follow BOD 22-01 guidance") is None
    assert _short_action("Apply updates per vendor instructions.") is None
    assert (
        _short_action("Disable the web UI until patched. Then upgrade.") == "Disable the web UI until patched"
    )


def test_group_items_name_the_matched_product_and_overdue() -> None:
    from datetime import date

    from waldo.notify.message import matched_product
    from waldo.notify.render import deadline, headline

    assert matched_product("affected product 'Sudo Sudo' ~ /\\bsudo$/", "sudo / polkit / curl") == "Sudo"
    assert matched_product("affected product 'Microsoft Word' ~ /x/", "Office / Acrobat") == "Microsoft Word"
    assert matched_product("affected product 'Keycloak' ~ /x/", "Keycloak") is None  # single product item
    assert matched_product("title ~ /x/: something", "a / b") is None
    msg = sample(product="Sudo", patch_by=date(2026, 10, 20))
    assert headline(msg) == "CRITICAL | Sudo"
    assert deadline(msg, today=date(2026, 11, 27)) == ("Overdue since", "Tue 20 Oct")


def test_red_hat_record_affected_and_fixed() -> None:
    """The real CVE-2026-120984 record: default affected, "unaffected from 26.4.18-1", plus a fixed stream."""
    import json
    import re as _re

    from waldo.notify.message import _affected
    from waldo.sources.cvelist import parse_record

    doc = json.loads((Path(__file__).parent / "fixtures" / "redhat" / "CVE-2026-120984.json").read_text())
    event = parse_record(doc, "cvelist")
    assert event is not None
    lines, more, fixed = _affected([event], set(), [_re.compile(r"keycloak", _re.I)])
    assert lines == ["Red Hat build of Keycloak 26.4 < 26.4.18-1"] and more == 0
    assert fixed == ["26.4.18"]  # the fixed stream, not the container builds
    # without the alias filter RH-SSO 7 is listed too, never the unaffected 26.4.18 stream
    everything, _, _ = _affected([event], set(), [])
    assert everything == ["Red Hat build of Keycloak 26.4 < 26.4.18-1", "Red Hat Single Sign-On 7"]


def test_vmware_other_stream_is_not_a_fix() -> None:
    from test_pipeline import cve_event
    from waldo.core.models import Affected
    from waldo.notify.message import _affected

    vmware = cve_event("CVE-2026-1", None, None).model_copy(update={"affected": [
        Affected(vendor="VMware", product="vCenter Server 8.0", default_status="affected"),
        Affected(vendor="VMware", product="vCenter Server 7.0", default_status="unaffected"),
    ]})  # fmt: skip
    assert _affected([vmware], set(), []) == (["vCenter Server 8.0"], 0, [])


def test_updated_record_and_raised_level_say_what_changed() -> None:
    from dataclasses import replace
    from datetime import date

    from waldo.notify.message import change_text, novelty_of
    from waldo.notify.render import discord_payload

    assert novelty_of("2026-11-20", "2026-11-27T10:00:00+00:00") == "new"
    assert novelty_of("2019-03-04", "2026-12-01T20:00:00+00:00") == "updated"
    assert novelty_of(None, "2026-12-01T20:00:00+00:00") == "new"
    change = change_text("updated", None, Level.LOW, [], "nvd", "cpe", "CPE microsoft:windows_server_2016")
    assert change == "NVD updated it; matched by CPE microsoft:windows_server_2016"
    assert (
        change_text("updated", None, Level.LOW, [], "nvd", "alias", "title ~ /x/")
        == "NVD updated it; matched by name"
    )
    raised = change_text(
        "updated", Level.LOW, Level.HIGH, ["in CISA KEV", "EPSS >= 10%", "x"], "cisa-kev", "cpe", ""
    )
    assert raised == "LOW → HIGH: in CISA KEV; EPSS >= 10%"

    base = Message(finding_id=1, key="CVE-2019-0001", level=Level.LOW, title="Old bug", watch_id="w",
                   watch_name="Windows", published="2019-03-04")  # fmt: skip
    old = replace(base, novelty="updated", change=change)
    text = telegram_text(old, today=date(2026, 12, 2))
    assert "🔁 <b>Updated record</b> | published Mon 4 Mar 2019" in text
    assert "✏️ <b>What changed:</b> NVD updated it; matched by CPE microsoft:windows_server_2016" in text
    up = replace(base, level=Level.HIGH, escalated_from=Level.LOW, change=raised)
    assert "⬆️ <b>Level raised:</b> LOW → HIGH: in CISA KEV; EPSS &gt;= 10%" in telegram_text(
        up, today=date(2026, 12, 2)
    )
    embed = discord_payload(old, username="W", today=date(2026, 12, 2))["embeds"][0]
    assert embed["description"].startswith(
        "🔁 **Updated record** | published Mon 4 Mar 2019\n✏️ **What changed:**"
    )
