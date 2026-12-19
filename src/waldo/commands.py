"""Bot commands in Telegram (ADR-050, ADR-063): ask Waldo instead of opening a terminal.

    /menu            buttons for everything below, in the topic where you ask
    /status          the numbers of the dashboard tiles, with the change over 7 days
    /overdue         the ten most overdue patches, with their finding numbers
    /dashboard       the management page as a file, here
    /cve CVE-…       one CVE: level, why, versions, links, PoC or exploit
    /find keycloak   open findings by product, CVE or a word of the title
    /fleet CVE-… | openssh   hosts and versions (private topics only)
    /exploits        the latest PoCs the exploit feed saw, posted or why not
    /help            this list

They work in every topic of a chat that has a Telegram channel with ``actions: true`` and answer in
the same topic. Who may ask: the same people who may press the buttons (ADR-037) – with
``actions_from`` only those user ids. Anything else is ignored without an answer. Facts about your
environment (hosts, installed versions) only in private destinations (ADR-055) or in a one-to-one
chat with the bot (add it as a Telegram channel with the user id as chat_id). Commands read;
they change nothing. ``waldo telegram commands --apply`` registers the list, so typing "/" shows it.
"""

from __future__ import annotations

import html
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import TelegramChannel
from waldo.core.models import Level
from waldo.logs import get_logger
from waldo.notify.channels import SendError, send_telegram_file, telegram_call

log = get_logger(__name__)

COMMAND = re.compile(r"^/([a-z_]+)(?:@([A-Za-z0-9_]+))?(?:\s+(.*))?$", re.DOTALL)
CVE_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$", re.IGNORECASE)

# (command, description) – also what `waldo telegram commands --apply` registers for the "/" menu
COMMANDS = [
    ("menu", "buttons for everything here"),
    ("status", "the numbers, with the change over 7 days"),
    ("overdue", "the most overdue patches"),
    ("cve", "one CVE: /cve CVE-2026-1234"),
    ("find", "open findings: /find keycloak"),
    ("fleet", "hosts and versions: /fleet CVE-… or a package"),
    ("exploits", "the latest PoCs and why they were posted or not"),
    ("dashboard", "the management page as a file"),
    ("help", "what Waldo can answer"),
]
HELP = (
    "<b>Waldo</b> – ask in any topic, the answer comes here\n"
    + "\n".join(f"/{name} – {html.escape(text)}" for name, text in COMMANDS)
    + "\n<i>Type / to see the list. Done / Snooze / Mute: the buttons under each finding.</i>"
)
MENU_BUTTONS = [
    [("📊 Status", "status"), ("⏰ Overdue", "overdue")],
    [("🧪 Exploits", "exploits"), ("🖥 Fleet top", "fleet")],
    [("📄 Dashboard", "dashboard"), ("❓ Help", "help")],
]
FIND_LIMIT = 10


def parse_full(text: str, bot: str | None) -> tuple[str, str] | None:
    """'/cve CVE-1' or '/cve@example_bot CVE-1' → ('cve', 'CVE-1'); a command for another bot → None."""
    found = COMMAND.match(text.strip())
    if not found:
        return None
    if found[2] and bot and found[2].lower() != bot.lower():
        return None
    return found[1], (found[3] or "").strip()


def parse(text: str, bot: str | None) -> str | None:
    """'/status' or '/status@example_bot' → 'status'; a command for another bot → None."""
    full = parse_full(text, bot)
    return full[0] if full else None


def ref_for(channel: TelegramChannel, thread: Any) -> str:
    """The destination a message came from: "tg-security:environment" for a known topic, else the channel."""
    for name, topic in channel.topics.items():
        if thread is not None and str(topic) == str(thread):
            return f"{channel.id}:{name}"
    return channel.id


def menu_markup() -> dict[str, Any]:
    return {
        "inline_keyboard": [[{"text": t, "callback_data": f"m:{c}"} for t, c in row] for row in MENU_BUTTONS]
    }


BACK = {"inline_keyboard": [[{"text": "◀ Menu", "callback_data": "m:menu"}]]}


# ---------------------------------------------------------------- answers


def cve_card(conn: sqlite3.Connection, config: ConfigBundle, ident: str, *, private: bool) -> dict[str, Any]:
    """A finding's message (as Waldo sent it) or, without a finding, what is known about the CVE."""
    from dataclasses import replace

    from waldo.notify.message import build_message, exploit_label
    from waldo.notify.render import telegram_payload

    ident = ident.strip().upper() if ident.upper().startswith("CVE-") else ident.strip()
    row = conn.execute("SELECT threat_key FROM threat_ids WHERE ident = ? LIMIT 1", (ident,)).fetchone()
    key = row[0] if row else ident
    t = conn.execute("SELECT * FROM threats WHERE key = ?", (key,)).fetchone()
    if t is None:
        return {"text": f"No record of {html.escape(ident)} yet."}
    f = conn.execute(
        "SELECT id FROM findings WHERE threat_key = ? AND domain = 'security' AND level > 0"
        " ORDER BY level DESC, updated_at DESC LIMIT 1",
        (key,),
    ).fetchone()
    fleet = _fleet_line(conn, key) if private else ""
    if f is not None:
        msg = build_message(conn, int(f[0]), config)
        if not private:
            msg = replace(msg, installed=None)
        payload = telegram_payload(msg)
        payload.pop("disable_notification", None)
        if intel := intel_line(conn, config, key):
            payload["text"] += f"\n\n🧭 <b>Intel:</b> {html.escape(intel)}"
        if fleet:
            payload["text"] += f"\n\n🖥 <b>Fleet:</b> {html.escape(fleet)}"
        return payload
    refs = conn.execute(
        "SELECT type, url, verified FROM refs WHERE threat_key = ? AND"
        " (type IN ('poc', 'exploit') OR (type = 'scanner' AND verified = 1))"
        " ORDER BY verified DESC, first_seen",
        (key,),
    ).fetchall()
    facts = []
    if t["cvss"] is not None:
        facts.append(f"CVSS {t['cvss']:.1f}")
    if t["epss"] is not None:
        facts.append(f"EPSS {t['epss']:.0%}")
    if t["kev"]:
        facts.append("CISA KEV")
    if t["exploit_maturity"] not in (None, "none"):
        facts.append(f"exploit: {t['exploit_maturity']}")
    lines = [f"<b>{html.escape(key)}</b> {html.escape(t['title'] or '')}"]
    if facts:
        lines.append(html.escape(" | ".join(facts)))
    if intel := intel_line(conn, config, key):
        lines.append(f"🧭 <b>Intel:</b> {html.escape(intel)}")
    lines.append("<i>Not matched to your watchlist.</i>")
    if fleet:
        lines.append(f"🖥 <b>Fleet:</b> {html.escape(fleet)}")
    buttons = (
        [[{"text": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{key}"}]]
        if key.startswith("CVE-")
        else []
    )
    for r in refs[:3]:
        buttons.append(
            [{"text": exploit_label(r["type"], r["url"], bool(r["verified"]))[:40], "url": r["url"]}]
        )
    card: dict[str, Any] = {"text": "\n".join(lines)}
    if buttons:
        card["reply_markup"] = {"inline_keyboard": buttons}
    return card


INTEL_NAMES = {"euvd": "ENISA EUVD", "vulncheck_kev": "VulnCheck KEV", "circl": "CIRCL"}


def intel_line(conn: sqlite3.Connection, config: ConfigBundle, key: str) -> str:
    """Everything known about exploitation and detection in one line, cvemap-style (ADR-077)."""
    t = conn.execute("SELECT kev, epss, epss_percentile, exploit_maturity FROM threats WHERE key = ?",
                     (key,)).fetchone()  # fmt: skip
    if t is None:
        return ""
    types = {s.id: s.type for s in config.sources.sources}
    said = {
        INTEL_NAMES[types[r[0]]]
        for r in conn.execute(
            "SELECT DISTINCT e.source_id FROM events e JOIN event_threats et ON et.event_id = e.id"
            " WHERE et.threat_key = ? AND e.summary LIKE 'Exploited:%'",
            (key,),
        )
        if types.get(r[0]) in INTEL_NAMES
    }
    parts = (["CISA KEV"] if t["kev"] else []) + sorted(said)
    out = ["exploited: " + ", ".join(parts)] if parts else []
    if t["epss"] is not None:
        top = f" (top {max(1, round((1 - t['epss_percentile']) * 100))}%)" if t["epss_percentile"] else ""
        out.append(f"EPSS {t['epss']:.0%}{top}")
    counts = conn.execute(
        "SELECT SUM(type IN ('poc', 'exploit') AND verified = 0),"
        " SUM(type IN ('exploit', 'scanner') AND verified = 1),"
        " SUM(type = 'scanner' AND verified = 0 AND title LIKE 'Sigma%') FROM refs WHERE threat_key = ?",
        (key,),
    ).fetchone()
    pocs, ready, sigma = (int(c or 0) for c in counts)
    if ready:
        out.append(f"ready-made exploits {ready}")
    if pocs:
        out.append(f"PoCs {pocs}")
    if sigma:
        out.append(f"Sigma rules {sigma}")
    return " | ".join(out)


def _fleet_line(conn: sqlite3.Connection, key: str) -> str:
    row = conn.execute(
        "SELECT COUNT(DISTINCT agent_name), GROUP_CONCAT(DISTINCT package) FROM fleet_vulns v"
        " JOIN threat_ids i ON i.ident = v.cve WHERE i.threat_key = ? AND v.inactive_kernel = 0",
        (key,),
    ).fetchone()
    if not row or not row[0]:
        return ""
    packages = ", ".join(sorted(set((row[1] or "").split(",")))[:3])
    return f"{row[0]} host{'s' if row[0] != 1 else ''} ({packages})"


def find_answer(conn: sqlite3.Connection, query: str) -> dict[str, Any]:
    """Open findings by product, CVE or a word of the title; buttons open each one."""
    from waldo.notify.digest import LEVEL_ICON

    query = query.strip()
    if len(query) < 2:
        return {"text": "Usage: /find keycloak  (a product, a CVE or a word of the title)"}
    like = f"%{query.replace('%', '').replace('_', '')}%"
    rows = conn.execute(
        "SELECT f.level, f.watch_id, t.key, t.title, t.cvss"
        " FROM findings f JOIN threats t ON t.key = f.threat_key"
        " WHERE f.domain = 'security' AND f.level > 0 AND f.state NOT IN ('acked', 'muted')"
        " AND (t.key LIKE ? OR f.watch_id LIKE ? OR t.title LIKE ?)"
        " ORDER BY f.level DESC, t.cvss DESC, f.updated_at DESC LIMIT ?",
        (like, like, like, FIND_LIMIT + 1),
    ).fetchall()
    if not rows:
        return {"text": f"No open findings for “{html.escape(query)}”."}
    lines = [f"<b>🔎 {html.escape(query)}</b>: {min(len(rows), FIND_LIMIT)} open finding(s)", ""]
    buttons: list[list[dict[str, str]]] = []
    for r in rows[:FIND_LIMIT]:
        icon = LEVEL_ICON.get(Level(r["level"]), "•")
        cvss = f" | CVSS {r['cvss']:.1f}" if r["cvss"] is not None else ""
        title = (r["title"] or "")[:70]
        lines.append(
            f"{icon} {html.escape(r['key'])} <b>{html.escape(r['watch_id'])}</b> {html.escape(title)}{cvss}"
        )
        if len(buttons) == 0 or len(buttons[-1]) == 2:
            buttons.append([])
        buttons[-1].append({"text": r["key"][:30], "callback_data": f"c:{r['key']}"[:64]})
    if len(rows) > FIND_LIMIT:
        lines.append("… more: waldo findings --watch … in the terminal")
    return {"text": "\n".join(lines), "reply_markup": {"inline_keyboard": buttons}}


def fleet_answer(conn: sqlite3.Connection, config: ConfigBundle, arg: str) -> str:
    from waldo.fleet import _hosts, _line, fleet_cves, signal_text

    rules = config.rules.fleet
    if rules is None:
        return "The fleet view is off (no fleet: in rules.yaml)."
    arg = arg.strip()
    items = fleet_cves(conn, rules, only_signals=not arg)
    if CVE_RE.match(arg):
        found = [i for i in items if i.cve == arg.upper()]
        if not found:
            return f"{html.escape(arg.upper())} is not on any host (by the last Wazuh data)."
        i = found[0]
        parts = [f"<b>🖥 {i.cve}</b> {html.escape(i.title or '')}", f"Hosts: {html.escape(_hosts(i, rules))}",
                 f"Packages: {html.escape(', '.join(i.packages))}"]  # fmt: skip
        if i.fixed_in:
            parts.append(f"Fixed in: {html.escape(', '.join(i.fixed_in[:3]))}")
        elif i.no_fix:
            parts.append("Fixed in: no fixed version yet (per OSV)")
        if i.signals:
            parts.append(f"Signals: {html.escape(signal_text(i.signals))}")
        return "\n".join(parts)
    if arg:
        word = arg.lower()
        items = [i for i in items if any(word in p.lower() for p in i.packages)]
        if not items:
            return f"No vulnerable package matching “{html.escape(arg)}” on the fleet."
        head = f"<b>🖥 {html.escape(arg)}</b>: {len(items)} CVE(s) on the fleet"
    else:
        head = f"<b>🖥 Fleet top</b>: {len(items)} CVE(s) with a signal"
    return "\n".join([head, ""] + [_line(i, rules) for i in items[:10]])


def exploits_answer(conn: sqlite3.Connection, config: ConfigBundle) -> str:
    from waldo.exploits import exploit_rows

    if config.rules.exploits is None:
        return "The exploit feed is off (no exploits: in rules.yaml)."
    rows = exploit_rows(conn, limit=10)
    if not rows:
        return "No new PoCs recorded yet."
    lines = ["<b>🧪 Latest PoCs</b>", ""]
    for r in rows:
        status = "posted" if r["posted"] and "sent" in r["posted"] else (r["reason"] or "not posted")
        cvss = f" | CVSS {r['cvss']:.1f}" if r["cvss"] is not None else ""
        lines.append(f"{html.escape(r['threat_key'])} – {r['repos']} repo(s){cvss} – {html.escape(status)}")
    return "\n".join(lines)


def status_text(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> str:
    from waldo.dashboard import build

    board = build(conn, config, now)
    lines = [f"<b>📊 Status</b> · {board.generated.strftime('%d %b %H:%M')}", ""]
    for t in board.tiles:
        change = (
            ""
            if t.delta in (None, 0)
            else f" ({'+' if (t.delta or 0) > 0 else '-'}{abs(t.delta or 0)} in 7 days)"
        )
        mark = "🔴" if t.value else "🟢"
        lines.append(f"{mark} {html.escape(t.label)}: <b>{t.value}</b>{change}")
    found = sum(f for _, f, _ in board.weeks[-1:])
    done = sum(d for _, _, d in board.weeks[-1:])
    lines += ["", f"This week: {found} found (high and above), {done} marked done"]
    if board.fleet_note:
        lines.append(f"<i>Fleet numbers{html.escape(board.fleet_note)}</i>")
    ok, failing = board.sources
    lines.append(f"Sources: {ok} ok" + (f", failing: {html.escape(', '.join(failing))}" if failing else ""))
    return "\n".join(lines)


def overdue_text(conn: sqlite3.Connection, config: ConfigBundle, now: datetime) -> str:
    from waldo.reports import overdue_findings

    items = overdue_findings(conn, config, now)
    if not items:
        return "✅ Nothing is overdue."
    lines = [f"<b>⏰ Overdue: {len(items)}</b>", ""]
    for o in items[:10]:
        kev = " · KEV" if o.kev else ""
        lines.append(
            f"#{o.finding_id} {html.escape(o.key)} {html.escape(o.watch_id)} – {o.days} days over{kev}"
        )
    if len(items) > 10:
        lines.append(f"… +{len(items) - 10}: waldo overdue")
    return "\n".join(lines)


def reply_for(
    conn: sqlite3.Connection,
    config: ConfigBundle,
    channel: TelegramChannel,
    thread: Any,
    command: str,
    arg: str,
    now: datetime,
    chat_type: str | None = None,
) -> dict[str, Any] | None:
    """The answer as a sendMessage body without chat and thread; None: not ours, stay quiet."""
    return reply_body(conn, config, command, arg, now, private=_private(config, channel, thread, chat_type))


def reply_body(
    conn: sqlite3.Connection, config: ConfigBundle, command: str, arg: str, now: datetime, *, private: bool
) -> dict[str, Any] | None:
    """A command's answer as Telegram HTML text and inline keyboard, for any chat (the Discord bot
    converts it, ADR-071); ``private``: the asker may see hosts and versions."""
    if command == "status":
        return {"text": status_text(conn, config, now)}
    if command == "overdue":
        return {"text": overdue_text(conn, config, now)}
    if command in ("help", "start"):
        return {"text": HELP}
    if command == "menu":
        return {"text": "<b>Waldo</b> – pick one; /cve, /find and /fleet take a word after them.",
                "reply_markup": menu_markup()}  # fmt: skip
    if command == "cve":
        if not CVE_RE.match(arg):
            return {"text": "Usage: /cve CVE-2026-1234"}
        return cve_card(conn, config, arg, private=private)
    if command == "find":
        return find_answer(conn, arg)
    if command == "fleet":
        if not private:
            return {"text": "Hosts and versions are shown only in private topics (environment_channels)."}
        return {"text": fleet_answer(conn, config, arg)}
    if command == "exploits":
        return {"text": exploits_answer(conn, config)}
    return None


def _send_dashboard(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    channel: TelegramChannel,
    thread: Any,
    now: datetime,
    data_dir: Path | None,
    chat_type: str | None = None,
) -> str | None:
    """Sends the file; returns a text to send instead when it cannot."""
    if data_dir is None:
        return "The dashboard is written by the service; run it with waldo service."
    if not _private(config, channel, thread, chat_type):
        return "The dashboard is sent only to private topics (dashboard.channels, environment_channels)."
    from waldo.dashboard import write_dashboard

    path = write_dashboard(conn, config, data_dir, now)
    send_telegram_file(client, channel, path.name, path.read_bytes(),
                       "📊 <b>Security status</b> – open in a browser", thread=thread)  # fmt: skip
    return None


def answer(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    token: str,
    channel: TelegramChannel,
    message: dict[str, Any],
    command: str,
    now: datetime,
    data_dir: Path | None,
    arg: str = "",
) -> None:
    thread = message.get("message_thread_id")
    base: dict[str, Any] = {
        "chat_id": message["chat"]["id"],
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
        "reply_parameters": {"message_id": message["message_id"], "allow_sending_without_reply": True},
    }
    if thread:
        base["message_thread_id"] = thread
    chat_type = message["chat"].get("type")
    if command == "dashboard":
        text = _send_dashboard(conn, client, config, channel, thread, now, data_dir, chat_type)
        if text is not None:
            telegram_call(client, token, "sendMessage", base | {"text": text})
        return
    body = reply_for(conn, config, channel, thread, command, arg, now, chat_type)
    if body is None:
        return  # not ours: stay quiet in a shared group
    telegram_call(client, token, "sendMessage", base | body)


def on_button(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    token: str,
    channel: TelegramChannel,
    message: dict[str, Any],
    data: str,
    now: datetime,
    data_dir: Path | None,
) -> None:
    """Menu buttons ("m:status") replace the menu with the answer and a ◀ Menu button; a CVE button
    from /find ("c:CVE-…") sends its card below."""
    thread = message.get("message_thread_id")
    chat = message["chat"]["id"]
    chat_type = message["chat"].get("type")
    kind, _, value = data.partition(":")
    if kind == "c":
        body = cve_card(conn, config, value, private=_private(config, channel, thread, chat_type))
        out = {"chat_id": chat, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}} | body
        if thread:
            out["message_thread_id"] = thread
        telegram_call(client, token, "sendMessage", out)
        return
    if value == "dashboard":
        text = _send_dashboard(conn, client, config, channel, thread, now, data_dir, chat_type)
        if text is None:
            return
        body = {"text": text, "reply_markup": BACK}
    elif value == "menu":
        body = reply_for(conn, config, channel, thread, "menu", "", now, chat_type) or {}
    else:
        body = reply_for(conn, config, channel, thread, value, "", now, chat_type) or {"text": "?"}
        body["reply_markup"] = BACK
    telegram_call(client, token, "editMessageText", {
        "chat_id": chat, "message_id": message["message_id"], "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True}, **body,
    })  # fmt: skip


def _private(
    config: ConfigBundle, channel: TelegramChannel, thread: Any, chat_type: str | None = None
) -> bool:
    """A one-to-one chat with the bot is private by nature; in a group, the topic decides (ADR-055)."""
    from waldo.audience import is_private

    return chat_type == "private" or is_private(config, ref_for(channel, thread))


def handle_message(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    token: str,
    channels: list[TelegramChannel],
    message: dict[str, Any],
    now: datetime,
    bot: str | None,
    data_dir: Path | None,
) -> bool:
    """Answer a command when the sender may ask; True when it was one."""
    full = parse_full(str(message.get("text") or ""), bot)
    if full is None:
        return False
    command, arg = full
    chat = str((message.get("chat") or {}).get("id", ""))
    user = (message.get("from") or {}).get("id")
    channel = next((c for c in channels if c.chat_id == chat), None)
    if channel is None or (channel.actions_from and user not in channel.actions_from):
        log.warning("telegram command refused", chat=chat, user=user, command=command)
        return True
    log.info("telegram command", command=command, user=user)
    try:
        answer(conn, client, config, token, channel, message, command, now, data_dir, arg)
    except SendError as exc:
        log.warning("telegram command not answered", command=command, error=str(exc))
    return True
