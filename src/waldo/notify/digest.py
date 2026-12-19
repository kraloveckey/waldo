"""Daily digest (ADR-031): one message per channel with everything below the instant levels.

Findings routed in ``digest`` mode wait as pending notifications. When the ``schedule.digest`` cron
time has passed since the channel's last digest (meta ``digest.last:<channel_ref>``), they are sent
together:

* two sections – new CVEs, then updated records (old CVEs a source changed, raised levels) – so an
  old record never reads like fresh news;
* inside a section, highest level first, one line per finding with its link, CVSS and signal;
* more than ``GROUP_AFTER`` findings of one product in a section fold into one line ("Linux kernel:
  28 CVEs, max CVSS 7.8 – CVE-…, CVE-…, CVE-… +25");
* long digests are split into several messages, at most ``digest.max_parts`` (20); email gets all.

All notifications of a digest are marked sent once every part went out; a failed part leaves them
pending for the next cycle.
"""

from __future__ import annotations

import html
import json
import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
from waldo.core.models import Level
from waldo.cron import parse as parse_cron
from waldo.logs import get_logger
from waldo.notify.channels import SendError, not_configured, send_discord, send_telegram, send_text
from waldo.notify.message import Link, Message, build_message
from waldo.notify.render import SEP, _day, _dl, _nomention, headline, poc_name, signal

log = get_logger(__name__)

LAST_KEY = "digest.last:"
GROUP_AFTER = 3  # more findings of one product in a section fold into one line
MAX_ITEMS = 5000  # built per digest; beyond that only counted
GROUP_BUDGET = 3000  # chat channels: characters of CVE links per line of a folded product
TELEGRAM_PART = 3800
DISCORD_PART = 3900
TITLE_CHARS = 60
LEVEL_ICON = {Level.CRITICAL: "🚨", Level.HIGH: "🔴", Level.MEDIUM: "🟠", Level.LOW: "🟡", Level.INFO: "⚪"}


@dataclass
class Entry:
    notification_ids: list[int]
    message: Message


@dataclass
class Digest:
    channel_ref: str
    entries: list[Entry]
    more: int = 0  # findings beyond MAX_ITEMS, only counted
    since: datetime | None = None
    list_updated_from: Level = Level.MEDIUM  # updated old records below it are only counted
    links_per_group: int = 0  # CVE links on a folded product line; 0: all of them
    max_parts: int = 20  # messages per digest in chat channels; the rest is counted
    notification_ids: list[int] = field(default_factory=list)
    covered_ids: list[int] = field(default_factory=list)  # sent instantly meanwhile: dropped, not repeated


def _local(config: ConfigBundle, now: datetime) -> datetime:
    return now.astimezone(ZoneInfo(config.rules.schedule.timezone))


def due_at(config: ConfigBundle, last: datetime | None, now: datetime) -> datetime | None:
    """The scheduled time this digest is owed for, or None if it is not due."""
    expr = config.rules.schedule.digest
    if not expr:
        return None
    scheduled = parse_cron(expr).previous(_local(config, now).replace(tzinfo=None))
    if scheduled is None:
        return None
    scheduled = scheduled.replace(tzinfo=ZoneInfo(config.rules.schedule.timezone))
    return scheduled if last is None or last < scheduled else None


def _last(conn: sqlite3.Connection, ref: str) -> datetime | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY + ref,)).fetchone()
    return datetime.fromisoformat(row[0]) if row else None


def collect_digest(conn: sqlite3.Connection, config: ConfigBundle, ref: str) -> Digest:
    rows = conn.execute(
        "SELECT n.id, n.finding_id, f.level, f.notified_level FROM notifications n"
        " JOIN findings f ON f.id = n.finding_id"
        " WHERE n.status = 'pending' AND n.mode = 'digest' AND n.channel_ref = ?"
        " ORDER BY f.level DESC, f.id DESC",
        (ref,),
    ).fetchall()
    by_finding: dict[int, list[int]] = {}
    covered: list[int] = []
    for row in rows:
        if row["notified_level"] is not None and row["notified_level"] >= row["level"]:
            covered.append(row["id"])  # already sent instantly at this level (it was raised meanwhile)
            continue
        by_finding.setdefault(row["finding_id"], []).append(row["id"])
    entries: list[Entry] = []
    for finding_id, ids in list(by_finding.items())[:MAX_ITEMS]:
        try:
            entries.append(Entry(ids, build_message(conn, finding_id, config)))
        except KeyError:
            continue
    digest = Digest(
        ref, entries, more=max(0, len(by_finding) - MAX_ITEMS), since=_last(conn, ref),
        list_updated_from=config.rules.digest.list_updated_from,
        links_per_group=config.rules.digest.links_per_group, max_parts=config.rules.digest.max_parts,
    )  # fmt: skip
    digest.notification_ids = [n for ids in by_finding.values() for n in ids]
    digest.covered_ids = covered
    return digest


# ---------------------------------------------------------------- layout, shared by both channels


@dataclass
class Line:
    level: Level
    product: str
    text_html: str
    text_md: str
    poc: bool = False  # links an unverified PoC: the digest adds the isolated-VM note once


POC_NOTE = "PoC links are unverified and may be malicious: open them only in an isolated VM."


def _exploit_name(link: Link) -> str:
    """ "Metasploit module", "Exploit-DB 51234", "Nuclei template", or the PoC repository."""
    return link.label if link.verified else poc_name(link)


def _a_html(url: str, text: str) -> str:
    return f'<a href="{html.escape(url, quote=True)}">{html.escape(text)}</a>'


def _product(msg: Message) -> str:
    return headline(msg).split(SEP, 1)[-1]


def _nvd(key: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{key}" if key.startswith("CVE-") else ""


def _link_html(msg: Message) -> str:
    url = (msg.primary.url if msg.primary else "") or _nvd(msg.key)
    key = html.escape(msg.key)
    return f'<a href="{html.escape(url, quote=True)}">{key}</a>' if url else key


def _link_md(msg: Message) -> str:
    url = (msg.primary.url if msg.primary else "") or _nvd(msg.key)
    return _dl(Link(msg.key, url)) if url else msg.key


def _facts(msg: Message) -> list[str]:
    parts = [f"CVSS {msg.cvss_value}"] if msg.cvss_value else []
    if sig := signal(msg):
        parts.append(sig[1])
    if (msg.novelty == "updated" or msg.escalated_from is not None) and msg.change:
        parts.append(msg.change.split(";")[0].replace(" updated it", " update"))
    return parts


def _short(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= TITLE_CHARS else text[: TITLE_CHARS - 1].rstrip() + "…"


def _line(msg: Message) -> Line:
    icon = "⬆️" if msg.escalated_from is not None else LEVEL_ICON.get(msg.level, "•")
    product = _product(msg)
    facts = _facts(msg)
    title = _short(msg.title)
    tail_html = "".join(f"{SEP}{html.escape(f)}" for f in facts)
    tail_md = "".join(f"{SEP}{_nomention(f)}" for f in facts)
    exploit = msg.exploits[0] if msg.exploits else None
    if exploit is not None:  # the signal names what there is; the link is the first of it (ADR-058)
        name = _exploit_name(exploit)
        tail_html += f": {_a_html(exploit.url, name)}"
        tail_md += f": {_dl(exploit, name)}"
    return Line(
        msg.level,
        product,
        f"{icon} <b>{html.escape(product)}</b>: {_link_html(msg)} {html.escape(title)}{tail_html}",
        f"{icon} **{_nomention(product)}**: {_link_md(msg)} {_nomention(title)}{tail_md}",
        poc=exploit is not None and not exploit.verified,
    )


def _with_exploit(msg: Message) -> tuple[str, str]:
    """A CVE link in a folded group, with "(PoC)" or "(exploit)" after it when there is one."""
    if not msg.exploits:
        return _link_html(msg), _link_md(msg)
    e = msg.exploits[0]
    label = "exploit" if e.verified else "PoC"
    return f"{_link_html(msg)} ({_a_html(e.url, label)})", f"{_link_md(msg)} ({_dl(e, label)})"


EMAIL_LINKS = 12


def _group(msgs: list[Message], links: int = 0, budget: int | None = None) -> list[Line]:
    """A product with many findings: one paragraph with the count, the worst CVSS and its CVE links –
    all of them, or the first ``links`` and a count. Chat channels pass a ``budget`` (characters per
    line): a longer list goes on in lines that repeat the product ("↳ Chrome (cont.)"), so a message
    split in parts never starts with links of an unnamed product. Email passes none: one paragraph."""
    top = msgs[0]
    product = _product(top)
    scores = [float(m.cvss_value) for m in msgs if m.cvss_value]
    worst = f", max CVSS {max(scores):.1f}" if scores else ""
    shown = msgs[:links] if links else msgs
    rest = f" +{len(msgs) - len(shown)} more" if len(msgs) > len(shown) else ""
    icon = LEVEL_ICON.get(top.level, "•")
    pairs = [_with_exploit(m) for m in shown]
    chunks: list[list[tuple[str, str]]] = [[]]
    used = 0
    for pair in pairs:
        size = max(len(pair[0]), len(pair[1])) + 2
        if budget is not None and chunks[-1] and used + size > budget:
            chunks.append([])
            used = 0
        chunks[-1].append(pair)
        used += size
    out = []
    for n, chunk in enumerate(chunks):
        tail = rest if n == len(chunks) - 1 else ""
        if n == 0:
            head_html = f"{icon} <b>{html.escape(product)}</b>: {len(msgs)} CVEs{worst} – "
            head_md = f"{icon} **{_nomention(product)}**: {len(msgs)} CVEs{worst} – "
        else:
            head_html = f"↳ <b>{html.escape(product)}</b> (cont.): "
            head_md = f"↳ **{_nomention(product)}** (cont.): "
        out.append(Line(top.level, product, head_html + ", ".join(h for h, _ in chunk) + tail,
                        head_md + ", ".join(m for _, m in chunk) + tail,
                        poc=any(m.exploits and not m.exploits[0].verified for m in shown)))  # fmt: skip
    return out


def section_lines(msgs: list[Message], links: int = 0, budget: int | None = None) -> list[Line]:
    """One line per finding, products with many findings folded; highest level first."""
    by_key: dict[tuple[int, str], list[Message]] = {}
    for msg in msgs:
        by_key.setdefault((-int(msg.level), _product(msg)), []).append(msg)
    lines: list[Line] = []

    def worst(group: list[Message]) -> float:
        return max((float(m.cvss_value) for m in group if m.cvss_value), default=0.0)

    # highest level first; inside a level the worst CVSS first, folded groups after single lines
    order = sorted(
        by_key.items(), key=lambda kv: (kv[0][0], len(kv[1]) > GROUP_AFTER, -worst(kv[1]), kv[0][1])
    )
    for (_, _), group in order:
        if len(group) > GROUP_AFTER:
            lines += _group(sorted(group, key=lambda m: -float(m.cvss_value or 0)), links, budget)
        else:
            lines += [_line(m) for m in sorted(group, key=lambda m: -float(m.cvss_value or 0))]
    return lines


def _quiet_update(msg: Message, floor: Level) -> bool:
    """An updated old record worth only a count: below the floor, not raised, not exploited."""
    return (
        msg.novelty == "updated" and msg.escalated_from is None and msg.level < floor
        and not (msg.kev_added or msg.exploit == "exploited")
    )  # fmt: skip


def sections(digest: Digest, budget: int | None = None) -> list[tuple[str, list[Line]]]:
    # links_per_group shortens folded products in chat (budget set); a mail shows EMAIL_LINKS of them,
    # since a paragraph of 35 CVE ids is not read either (ADR-074)
    links = digest.links_per_group if budget is not None else EMAIL_LINKS
    msgs = [e.message for e in digest.entries]
    new = [m for m in msgs if m.novelty == "new" and m.escalated_from is None]
    old = [m for m in msgs if m not in new and not _quiet_update(m, digest.list_updated_from)]
    out = []
    if new:
        out.append((f"🆕 New CVEs ({len(new)})", section_lines(new, links, budget)))
    if old:
        out.append((f"🔁 Updated records ({len(old)})", section_lines(old, links, budget)))
    return out


def counted_only(digest: Digest) -> int:
    return sum(1 for e in digest.entries if _quiet_update(e.message, digest.list_updated_from))


def _header(digest: Digest, today: date) -> tuple[str, str]:
    total = len(digest.entries) + digest.more
    new = sum(1 for e in digest.entries if e.message.novelty == "new" and e.message.escalated_from is None)
    since = f" since {_day(digest.since.date(), today)}" if digest.since else ""
    summary = f"{total} findings{since}: {new} new CVEs, {total - new} updated records"
    return f"📋 Digest{SEP}{_day(today, today)}", summary


def _split(blocks: list[str], limit: int) -> list[str]:
    parts: list[str] = []
    current = ""
    for block in blocks:
        candidate = f"{current}\n{block}" if current else block
        if len(candidate) > limit and current:
            parts.append(current)
            current = block
        else:
            current = candidate
    if current:
        parts.append(current)
    return parts


def telegram_blocks(digest: Digest, today: date, budget: int | None = GROUP_BUDGET) -> list[str]:
    """The digest as HTML lines; ``budget=None`` keeps every product on one line (email)."""
    title, summary = _header(digest, today)
    blocks = [f"<b>{html.escape(title)}</b>", html.escape(summary)]
    poc = False
    for name, lines in sections(digest, budget):
        blocks += ["", f"<b>{html.escape(name)}</b>"] + [ln.text_html for ln in lines]
        poc = poc or any(ln.poc for ln in lines)
    if poc:
        blocks += ["", f"<i>⚠️ {POC_NOTE}</i>"]
    if quiet := counted_only(digest):
        floor = digest.list_updated_from.name
        blocks += ["", f"<i>🔁 +{quiet} updated old records below {floor}, not listed: waldo findings</i>"]
    if digest.more:
        blocks += ["", f"<i>+{digest.more} more: waldo findings --origin live</i>"]
    return blocks


def email_text(digest: Digest, today: date) -> str:
    """One mail, no 4096 limit (ADR-043): every product on one line, no breaks between parts."""
    return "\n".join(telegram_blocks(digest, today, budget=None))


def telegram_parts(digest: Digest, today: date, *, all_parts: bool = False) -> list[str]:
    blocks = telegram_blocks(digest, today)
    parts = _split(blocks, TELEGRAM_PART)
    if len(parts) > digest.max_parts and not all_parts:
        dropped = sum(p.count("\n") + 1 for p in parts[digest.max_parts :])
        parts = parts[: digest.max_parts]
        parts[-1] += f"\n\n<i>… {dropped} more lines not shown: waldo findings --origin live</i>"
    return parts


def discord_parts(digest: Digest, today: date) -> list[str]:
    _, summary = _header(digest, today)
    blocks = [summary]
    poc = False
    for name, lines in sections(digest, GROUP_BUDGET):
        blocks += ["", f"**{name}**"] + [ln.text_md for ln in lines]
        poc = poc or any(ln.poc for ln in lines)
    if poc:
        blocks += ["", f"*⚠️ {POC_NOTE}*"]
    if quiet := counted_only(digest):
        floor = digest.list_updated_from.name
        blocks += ["", f"*🔁 +{quiet} updated old records below {floor}, not listed: waldo findings*"]
    if digest.more:
        blocks += ["", f"*+{digest.more} more: waldo findings --origin live*"]
    parts = _split(blocks, DISCORD_PART)
    if len(parts) > digest.max_parts:
        dropped = sum(p.count("\n") + 1 for p in parts[digest.max_parts :])
        parts = parts[: digest.max_parts]
        parts[-1] += f"\n\n*… {dropped} more lines not shown: waldo findings --origin live*"
    return parts


def payloads(
    digest: Digest, channel: TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel, today: date
) -> list[dict[str, object]]:
    if isinstance(channel, EmailChannel):  # one mail: no 4096 limit (ADR-043)
        return [{"text": email_text(digest, today)}]
    if isinstance(channel, TelegramChannel | GoogleChatChannel):  # Google Chat: the same parts (ADR-079)
        return [
            {"text": part, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}
            for part in telegram_parts(digest, today)
        ]
    title, _ = _header(digest, today)
    parts = discord_parts(digest, today)
    out: list[dict[str, object]] = []
    for i, part in enumerate(parts):
        embed: dict[str, object] = {
            "description": part,
            "color": 0x8B8D98,
            "footer": {"text": f"Waldo{SEP}part {i + 1} of {len(parts)}" if len(parts) > 1 else "Waldo"},
        }
        if i == 0:
            embed["title"] = title
        out.append({"username": channel.username, "embeds": [embed], "allowed_mentions": {"parse": []}})
    return out


# ---------------------------------------------------------------- sending


def deliver_digests(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    now: datetime,
    *,
    force: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Send every owed digest; returns how many digests went out."""
    refs = [r[0] for r in conn.execute(
        "SELECT DISTINCT channel_ref FROM notifications WHERE status = 'pending' AND mode = 'digest'"
    )]  # fmt: skip
    sent = 0
    for ref in refs:
        scheduled = due_at(config, _last(conn, ref), now)
        if scheduled is None and not force:
            continue
        channel_id, _, topic = ref.partition(":")
        channel = config.channels.get(channel_id)
        if not isinstance(
            channel, TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel
        ) or not_configured(channel):
            continue
        # rows owed to a channel that could not send for long (no SMTP yet): only the last week counts
        conn.execute(
            "UPDATE notifications SET status = 'dropped', last_error = 'stale' WHERE channel_ref = ?"
            " AND status = 'pending' AND mode = 'digest' AND created_at < ?",
            (ref, (now - timedelta(days=8)).isoformat()),
        )
        digest = collect_digest(conn, config, ref)
        if not digest.entries:
            if digest.covered_ids:  # only rows that went out instantly meanwhile: drop them
                conn.execute("BEGIN IMMEDIATE")
                conn.executemany(
                    "UPDATE notifications SET status = 'dropped', last_error = 'sent instantly at this level'"
                    " WHERE id = ?",
                    [(n,) for n in digest.covered_ids],
                )
                conn.execute("COMMIT")
            continue
        if not sections(digest) and not digest.more:
            # only updated old records below the listing floor: a digest that lists nothing is noise.
            # They stay visible in `waldo findings`.
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "UPDATE notifications SET status = 'dropped', last_error = 'quiet update, not listed'"
                " WHERE id = ?",
                [(n,) for n in digest.notification_ids + digest.covered_ids],
            )
            conn.execute("COMMIT")
            log.info("digest skipped", channel=ref, quiet=len(digest.entries))
            continue
        today = _local(config, now).date()
        external: str | None = None
        try:
            parts = payloads(digest, channel, today)
            for i, payload in enumerate(parts):
                if i:  # Telegram allows about 20 messages a minute in a group
                    sleep(3.1 if len(parts) > 10 else 1.1)
                if isinstance(channel, EmailChannel | GoogleChatChannel):
                    got = send_text(client, channel, payload, reply_to=external)  # Chat: in one thread
                elif isinstance(channel, TelegramChannel):
                    got = send_telegram(client, channel, payload, topic=topic or None)
                else:
                    got = send_discord(client, channel, payload)
                external = external or got
        except SendError as exc:
            log.warning("digest failed", channel=ref, error=str(exc))
            continue
        _mark_sent(conn, digest, external, now)
        sent += 1
        log.info("digest sent", channel=ref, findings=len(digest.entries) + digest.more)
    return sent


def _mark_sent(conn: sqlite3.Connection, digest: Digest, external: str | None, now: datetime) -> None:
    stamp = now.isoformat()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.executemany(
            "UPDATE notifications SET status = 'sent', sent_at = ?, external_id = ?, attempts = attempts + 1"
            " WHERE id = ?",
            [(stamp, external, n) for n in digest.notification_ids],
        )
        conn.executemany(
            "UPDATE notifications SET status = 'dropped', last_error = 'sent instantly at this level'"
            " WHERE id = ?",
            [(n,) for n in digest.covered_ids],
        )
        conn.executemany(
            "UPDATE findings SET state = 'notified', notified_level = MAX(COALESCE(notified_level, 0), level)"
            " WHERE id = (SELECT finding_id FROM notifications WHERE id = ?)",
            [(n,) for n in digest.notification_ids],
        )
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (LAST_KEY + digest.channel_ref, stamp),
        )
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, object, details) VALUES (?, 'waldo', 'digest', ?, ?)",
            (stamp, digest.channel_ref, json.dumps({"findings": len(digest.entries) + digest.more})),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
