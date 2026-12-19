"""Daily digest (ADR-031): schedule, layout (new vs updated, folding, parts) and delivery."""

# ruff: noqa: F811 – pytest fixtures imported from test_notify

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from datetime import UTC, date, datetime

import httpx
import pytest

from test_notify import ENV, bundle, conn, live_fortinet  # noqa: F401 – pytest fixtures
from waldo.config.loader import ConfigBundle
from waldo.core.models import Level
from waldo.notify.digest import Digest, Entry, deliver_digests, due_at, payloads, telegram_parts
from waldo.notify.message import Link, Message

TODAY = date(2026, 12, 2)


def msg(key: str, product: str, level: Level = Level.LOW, **kw: object) -> Message:
    base = Message(
        finding_id=int(key.rsplit("-", 1)[1]), key=key, level=level, title=f"Bug in {product}",
        watch_id=product.lower(), watch_name=product, cvss="7.8 (cna)", published="2026-11-30",
    )  # fmt: skip
    return replace(base, **kw)  # type: ignore[arg-type]


def digest_of(*messages: Message) -> Digest:
    return Digest("tg-security:digest", [Entry([i], m) for i, m in enumerate(messages)])


def test_due_once_per_scheduled_slot(bundle: ConfigBundle) -> None:
    # schedule.digest "0 9 * * 1-5" in Europe/Kyiv: 09:00 Kyiv = 07:00 UTC in winter
    before = datetime(2026, 12, 2, 6, 59, tzinfo=UTC)
    after = datetime(2026, 12, 2, 7, 1, tzinfo=UTC)
    last_yesterday = datetime(2026, 12, 1, 7, 0, tzinfo=UTC)
    assert due_at(bundle, last_yesterday, before) is None
    slot = due_at(bundle, last_yesterday, after)
    assert slot is not None and slot.astimezone(UTC) == datetime(2026, 12, 2, 7, 0, tzinfo=UTC)
    assert due_at(bundle, after, datetime(2026, 12, 2, 12, 0, tzinfo=UTC)) is None  # already sent today
    saturday = datetime(2026, 12, 5, 9, 0, tzinfo=UTC)
    assert due_at(bundle, datetime(2026, 12, 4, 7, 0, tzinfo=UTC), saturday) is None


def test_new_and_updated_sections_and_folding() -> None:
    kernel = [msg(f"CVE-2026-{i}", "Linux kernel") for i in range(10, 16)]
    old = msg("CVE-2019-0001", "Windows", novelty="updated", published="2019-03-04",
              change="NVD updated it; matched by CPE microsoft:windows_server_2016")  # fmt: skip
    raised = msg("CVE-2026-0002", "Keycloak", Level.MEDIUM, escalated_from=Level.LOW,
                 change="LOW → MEDIUM: EPSS >= 10%", exploit="poc")  # fmt: skip
    gimp = msg("CVE-2026-0003", "GIMP", primary=Link("Advisory", "https://gimp.example/a?x=1&y=2"))
    parts = telegram_parts(digest_of(*kernel, old, raised, gimp), TODAY)
    assert len(parts) == 1
    text = parts[0]
    assert text.startswith("<b>📋 Digest | Wed 2 Dec</b>\n9 findings: 7 new CVEs, 2 updated records")
    new_at, updated_at = text.index("🆕 New CVEs (7)"), text.index("🔁 Updated records (1)")
    assert new_at < updated_at
    # six kernel CVEs fold into one line with the worst score and three links
    assert "🟡 <b>Linux kernel</b>: 6 CVEs, max CVSS 7.8 – " in text and " +3" not in text  # all six listed
    assert '<a href="https://gimp.example/a?x=1&amp;y=2">CVE-2026-0003</a>' in text
    updated = text[updated_at:]
    assert (
        "⬆️ <b>Keycloak</b>" in updated
        and "Public PoC (per CISA, no link yet) | LOW → MEDIUM: EPSS &gt;= 10%" in updated
    )
    # the LOW updated Windows record is only counted (rules.digest.list_updated_from: MEDIUM)
    assert "<b>Windows</b>" not in updated
    assert "<i>🔁 +1 updated old records below MEDIUM, not listed: waldo findings</i>" in updated
    # an updated record that is exploited stays listed whatever its level
    exploited = replace(old, kev_added="2026-12-01")
    listed = telegram_parts(digest_of(exploited), TODAY)[0]
    assert "🔁 Updated records (1)" in listed and "<b>Windows</b>" in listed and "not listed" not in listed


def test_long_digest_is_split_and_capped() -> None:
    many = [msg(f"CVE-2026-{i}", f"Product {i}", title="x" * 200) for i in range(1, 400)]
    parts = telegram_parts(digest_of(*many), TODAY)
    assert 10 < len(parts) <= 20 and all(len(p) <= 4096 for p in parts)
    capped = digest_of(*many)
    capped.max_parts = 4
    short = telegram_parts(capped, TODAY)
    assert len(short) == 4 and "more lines not shown" in short[-1]
    assert len(telegram_parts(capped, TODAY, all_parts=True)) > 4  # email: everything


def test_a_big_product_lists_every_cve_in_lines() -> None:
    apple = [msg(f"CVE-2026-{i}", "Apple iOS", cvss="5.0") for i in range(1000, 1142)]
    parts = telegram_parts(digest_of(*apple), TODAY)
    text = "\n".join(parts)
    assert "Apple iOS</b>: 142 CVEs" in text and text.count(">CVE-2026-1") == 142  # each link once
    assert all(len(p) <= 4096 for p in parts)


def test_discord_layout(bundle: ConfigBundle) -> None:
    channel = bundle.channels.get("discord-critical")
    out = payloads(digest_of(msg("CVE-2026-0001", "GIMP")), channel, TODAY)  # type: ignore[arg-type]
    embed = out[0]["embeds"][0]  # type: ignore[index]
    assert embed["title"] == "📋 Digest | Wed 2 Dec"
    assert "[CVE-2026-0001](https://nvd.nist.gov/vuln/detail/CVE-2026-0001)" in embed["description"]
    assert out[0]["allowed_mentions"] == {"parse": []}


def test_deliver_marks_sent_once(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    live_fortinet(conn, bundle)
    finding = conn.execute("SELECT id FROM findings WHERE threat_key = 'CVE-2026-0020'").fetchone()[0]
    conn.execute(
        "INSERT INTO notifications (finding_id, channel_ref, mode, idempotency_key, status,"
        " created_at, level) VALUES (?, 'tg-security:digest', 'digest', 'k1', 'pending',"
        " '2026-12-02T06:00:00+00:00', 2)",
        (finding,),
    )
    sent: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 77}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    at = datetime(2026, 12, 2, 7, 5, tzinfo=UTC)
    assert deliver_digests(conn, client, bundle, at, sleep=lambda _: None) == 1
    assert sent[0]["message_thread_id"] == 12 and "CVE-2026-0020" in str(sent[0]["text"])
    row = conn.execute(
        "SELECT status, external_id FROM notifications WHERE idempotency_key = 'k1'"
    ).fetchone()
    assert (row[0], row[1]) == ("sent", "77")
    assert conn.execute("SELECT state FROM findings WHERE id = ?", (finding,)).fetchone()[0] == "notified"
    assert deliver_digests(conn, client, bundle, at, sleep=lambda _: None) == 0  # nothing pending, same slot
    assert len(sent) == 1


def test_finding_sent_instantly_meanwhile_is_not_repeated(
    conn: sqlite3.Connection, bundle: ConfigBundle
) -> None:
    from waldo.notify.digest import collect_digest

    live_fortinet(conn, bundle)
    finding = conn.execute("SELECT id, level FROM findings WHERE threat_key = 'CVE-2026-0020'").fetchone()
    conn.execute(
        "UPDATE findings SET notified_level = ?, state = 'notified' WHERE id = ?", (finding[1], finding[0])
    )
    conn.execute(
        "INSERT INTO notifications (finding_id, channel_ref, mode, idempotency_key, status,"
        " created_at, level) VALUES (?, 'tg-security:digest', 'digest', 'old-low', 'pending',"
        " '2026-12-01T06:00:00+00:00', 2)",
        (finding[0],),
    )
    digest = collect_digest(conn, bundle, "tg-security:digest")
    assert digest.entries == [] and len(digest.covered_ids) == 1
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(500)))
    assert (
        deliver_digests(conn, client, bundle, datetime(2026, 12, 2, 7, 5, tzinfo=UTC)) == 0
    )  # nothing to send
    status = conn.execute("SELECT status FROM notifications WHERE idempotency_key = 'old-low'").fetchone()[0]
    assert status == "dropped"


def test_a_digest_that_lists_nothing_is_not_sent(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    from waldo.notify import digest as digest_mod

    live_fortinet(conn, bundle)
    finding = conn.execute("SELECT id FROM findings WHERE threat_key = 'CVE-2026-0020'").fetchone()[0]
    conn.execute(
        "INSERT INTO notifications (finding_id, channel_ref, mode, idempotency_key, status,"
        " created_at, level) VALUES (?, 'tg-security:digest', 'digest', 'quiet', 'pending',"
        " '2026-12-02T06:00:00+00:00', 1)",
        (finding,),
    )
    row_id = conn.execute("SELECT id FROM notifications WHERE idempotency_key = 'quiet'").fetchone()[0]
    quiet = msg("CVE-2019-0001", "Windows", novelty="updated", published="2019-03-04")
    only_quiet = Digest("tg-security:digest", [Entry([row_id], quiet)], notification_ids=[row_id])
    monkeypatch.setattr(digest_mod, "collect_digest", lambda conn, config, ref: only_quiet)
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(500)))
    assert deliver_digests(conn, client, bundle, datetime(2026, 12, 2, 7, 5, tzinfo=UTC)) == 0
    status = conn.execute("SELECT status, last_error FROM notifications WHERE id = ?", (row_id,)).fetchone()
    assert tuple(status) == ("dropped", "quiet update, not listed")


def test_digest_links_the_exploit() -> None:
    from waldo.notify.digest import discord_parts

    poc = Link("PoC (unverified) – github.com", "https://github.com/someone/CVE-2026-0005-poc")
    msf = Link("Metasploit module", "https://github.com/rapid7/metasploit-framework/blob/master/m.rb", True)
    single = msg("CVE-2026-0005", "Samba", exploit="poc", exploits=[poc])
    weapon = msg("CVE-2026-0006", "GLPI", Level.MEDIUM, exploit="weaponized", exploits=[msf])
    group = [msg(f"CVE-2026-{i}", "Ubuntu") for i in range(10, 16)]
    group[2] = replace(group[2], exploit="poc", exploits=[poc])
    text = telegram_parts(digest_of(single, weapon, *group), TODAY)[0]
    assert (
        'Public PoC: <a href="https://github.com/someone/CVE-2026-0005-poc">someone/CVE-2026-0005-poc</a>'
        in text
    )
    assert "Public exploit: <a href=" in text and ">Metasploit module</a>" in text
    assert (
        '(<a href="https://github.com/someone/CVE-2026-0005-poc">PoC</a>)' in text
    )  # inside the folded group
    assert text.count("isolated VM") == 1
    clean = telegram_parts(digest_of(weapon), TODAY)[0]
    assert "isolated VM" not in clean  # Metasploit only: no note
    assert "Public PoC: [someone/CVE-2026-0005-poc](" in discord_parts(digest_of(single), TODAY)[0]


def test_a_big_product_is_one_paragraph_in_mail_and_named_again_in_chat() -> None:
    from waldo.notify.digest import discord_parts, email_text

    chrome = [msg(f"CVE-2026-{153000 + i}", "Google Chrome", cvss=None) for i in range(236)]
    mail = email_text(digest_of(*chrome), TODAY)
    lines = [ln for ln in mail.split("\n") if "CVE-2026-153" in ln]
    assert len(lines) == 1 and lines[0].count("CVE-2026-153") == 12 * 2  # 12 links (text + URL), one line
    assert lines[0].endswith(" +224 more")
    assert "\n\n\n" not in mail and "(cont.)" not in mail

    parts = telegram_parts(digest_of(*chrome), TODAY)
    assert len(parts) > 1
    for part in parts[1:]:  # every part names the product before its links
        first = next(ln for ln in part.split("\n") if "CVE-2026-153" in ln)
        assert first.startswith("↳ <b>Google Chrome</b> (cont.): ")
    assert sum(p.count(">CVE-2026-153") for p in parts) == 236
    discord = discord_parts(digest_of(*chrome), TODAY)
    assert all(len(p) <= 4096 for p in discord) and "↳ **Google Chrome** (cont.)" in discord[1]


def test_links_per_group_shortens_chat_and_mail_keeps_twelve() -> None:
    from waldo.notify.digest import email_text

    chrome = [msg(f"CVE-2026-{153000 + i}", "Google Chrome") for i in range(50)]
    digest = digest_of(*chrome)
    digest.links_per_group = 10
    chat = "\n".join(telegram_parts(digest, TODAY))
    assert chat.count(">CVE-2026-153") == 10 and " +40 more" in chat
    assert email_text(digest, TODAY).count(">CVE-2026-153") == 12  # the mail: EMAIL_LINKS (ADR-074)
