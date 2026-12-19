"""Telegram and Discord layouts (ADR-027, v4).

Built on common alerting practice (Slack message design guidelines, Grafana alert templates,
Discord embed conventions): break the text into short groups, give every line the same visual
anchor, and put the numbers people compare into a grid.

* Groups are separated by a blank line: what it is → how bad and by when → where → why me → details.
* Every fact line starts with an emoji anchor and a bold label; values are plain text.
* Telegram: the CVE id is ``code`` (tap to copy), affected versions are a bullet list, the
  description is collapsed; links are buttons with the same icons as the text, the PoC button names
  the repository.
* Discord: one embed – headline, linked title, short description, then a 3 by 2 grid of inline
  fields (CVE, CVSS, EPSS / Exploit, Patch by, Priority) and full-width fields for affected versions
  and links. Missing values show "–" so the grid never shifts.
* No debug small print – ``waldo explain <id>`` has the details.

Feed text is untrusted: Telegram text is HTML-escaped, Discord text has markdown and mentions
neutralised, every API limit is enforced (Telegram 4096 characters; Discord title 256, description
4096, field value 1024, 6000 per embed).
"""

from __future__ import annotations

import html
import re
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING, Any

from waldo.core.models import Level
from waldo.notify.message import Link, Message

if TYPE_CHECKING:
    from waldo.exploits import ExploitPost, Repo

TELEGRAM_LIMIT = 4096
SUMMARY_TELEGRAM = 600  # collapsed, so it may be longer
SUMMARY_DISCORD = 300
DISCORD_COLORS = {
    Level.CRITICAL: 0x8E1B2B,  # dark red: stands apart from high
    Level.HIGH: 0xE5484D,
    Level.MEDIUM: 0xF76B15,
    Level.LOW: 0xFFC53D,
    Level.INFO: 0x8B8D98,
}
EXPLOIT_COLOR = 0x8E4EC6
UNTRUSTED = "unverified – may be malicious, open only in an isolated VM"
NONE = "–"
TITLE_MAX = 160  # the title line; the full text is in the collapsed description
EPSS_RANK_MAX = 10  # show the EPSS rank only for the top 10% of CVEs
BLANK = "\u200b"  # a Discord field needs a name; a zero-width space shows none
SEP = " | "  # the middle dot was too small to read as a separator
TEST_NOTE = "Test message, example data"

# One icon per kind of line or link, the same in Telegram and Discord.
ICON = {
    "id": "🔖",
    "epss": "📈",
    "attack": "🌐",
    "cwe": "🧬",
    "score": "📊",
    "deadline": "⏰",
    "overdue": "⏰",
    "action": "🛠",
    "affected": "📦",
    "fixed": "✅",
    "why": "🎯",
    "published": "📅",
    "kev": "🏛",
    "poc": "⚠️",
    "test": "📝",
}
SIGNAL_ICON = {"exploited": "🔥", "weaponized": "💣", "poc": "🧪"}
LINK_ICONS = (
    (re.compile(r"^patch|fix|commit", re.I), "🩹"),
    (re.compile(r"^cve$", re.I), "🔖"),
    (re.compile(r"^nvd$", re.I), "🗂"),
    (re.compile(r"kev", re.I), "🏛"),
    (re.compile(r"release|changelog|notes", re.I), "🏷"),
    (re.compile(r"^all pocs$", re.I), "📚"),
    (re.compile(r"poc|exploit", re.I), "⚠️"),
)
LINK_DEFAULT_ICON = "📄"


# ---------------------------------------------------------------- shared wording


def _day(d: date | str, today: date | None = None) -> str:
    """ "Fri 4 Dec"; the year is added when it is not this year ("Mon 3 Mar 2019")."""
    if isinstance(d, str):
        d = date.fromisoformat(d[:10])
    year = "" if d.year == (today or datetime.now(UTC).date()).year else f" {d.year}"
    return f"{d.strftime('%a')} {d.day} {d.strftime('%b')}{year}"


def novelty_lines(msg: Message, today: date | None = None) -> list[tuple[str, str, str]]:
    """(icon, label, text) lines that say whether this is news: new CVE, updated record, raised level."""
    published = f"published {_day(msg.published, today)}" if msg.published else ""
    lines: list[tuple[str, str, str]] = []
    if msg.escalated_from is not None:
        lines.append(("⬆️", "Level raised:", msg.change or f"{msg.escalated_from.name} → {msg.level.name}"))
    elif msg.novelty == "updated":
        lines.append(("🔁", "Updated record", published))
        if msg.change:
            lines.append(("✏️", "What changed:", msg.change))
    else:
        lines.append(("🆕", "New CVE", published))
    return lines


def _short(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " …"


def display_title(msg: Message) -> str:
    """The title without a leading product prefix the headline already shows ("Keycloak-services: x")."""
    title = msg.title
    head, sep, rest = title.partition(": ")
    first = re.split(r"[\s/-]", (msg.product or msg.watch_name).lower(), maxsplit=1)[0]
    if sep and rest and len(head) <= 40 and first and head.lower().startswith(first):
        title = rest[:1].upper() + rest[1:]
    return cut_words(title, TITLE_MAX)


def cut_words(text: str, limit: int) -> str:
    """Shorten at a word boundary with "…", never in the middle of a word."""
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:-–")
    return cut + "…"


def signal(msg: Message) -> tuple[str, str] | None:
    """(icon, text) for the exploitation signal, or None."""
    if msg.kev_added or msg.exploit == "exploited":
        return SIGNAL_ICON["exploited"], "Exploited in the wild" + (" + ransomware" if msg.ransomware else "")
    if msg.exploit == "weaponized":
        return SIGNAL_ICON["weaponized"], "Public exploit"
    if msg.exploit == "poc":
        # no PoC link: CISA's assessment (SSVC "Exploitation: poc") says one exists, the link is not known
        return SIGNAL_ICON["poc"], "Public PoC" if msg.exploits else "Public PoC (per CISA, no link yet)"
    return None


def signal_short(msg: Message) -> str | None:
    sig = signal(msg)
    return sig[1].lower() if sig else None


def facts(msg: Message) -> list[str]:
    """CVE · CVSS · EPSS · signal, as plain parts (used by digests and previews)."""
    parts = [msg.key]
    if msg.cvss_value:
        parts.append(f"CVSS {msg.cvss_value}")
    if msg.epss is not None and msg.epss >= 0.01:
        parts.append(f"EPSS {msg.epss:.0%}")
    if text := signal_short(msg):
        parts.append(text)
    return parts


def epss_text(msg: Message) -> str | None:
    if msg.epss is None:
        return None
    return f"{msg.epss:.0%}" if msg.epss >= 0.01 else "<1%"


def epss_rank(msg: Message) -> str | None:
    """ "top 3%" – where the score sits among all scored CVEs; the bare probability is often tiny."""
    if msg.epss_percentile is None:
        return None
    top = max(1, round((1 - msg.epss_percentile) * 100))
    return f"top {top}%" if top <= EPSS_RANK_MAX else None  # "top 51%" says nothing


def affected_line(msg: Message) -> str | None:
    if not msg.affected:
        return None
    text = "; ".join(msg.affected) + (f" (+{msg.affected_more})" if msg.affected_more else "")
    if msg.fixed_in:
        text += f" → fixed in {', '.join(msg.fixed_in)}"
    return text


def _days(n: int) -> str:
    return "1 day" if n == 1 else f"{n} days"


def deadline(msg: Message, today: date | None = None) -> tuple[str, str] | None:
    """("Patch by", "Fri 4 Dec"), ("Overdue since", "Mon 20 Oct"), ("Patch within", "7d") or None."""
    if msg.patch_by is not None:
        today = today or datetime.now(UTC).date()
        return ("Overdue since" if msg.patch_by < today else "Patch by"), _day(msg.patch_by, today)
    if msg.sla:
        return "Patch within", msg.sla
    return None


def time_left(msg: Message, today: date | None = None) -> str | None:
    """ "in 7 days", "today", "3 days overdue" – relative to the deadline, or None."""
    if msg.patch_by is None:
        return None
    today = today or datetime.now(UTC).date()
    n = (msg.patch_by - today).days
    if n == 0:
        return "today"
    if n == 1:
        return "tomorrow"
    return f"in {_days(n)}" if n > 0 else f"{_days(-n)} overdue"


def _id_label(key: str) -> str:
    return key.split("-", 1)[0] if key.startswith(("CVE-", "GHSA-")) else "ID"


def link_icon(label: str) -> str:
    for pattern, icon in LINK_ICONS:
        if pattern.search(label):
            return icon
    return LINK_DEFAULT_ICON


def poc_name(link: Link) -> str:
    """The repository of a PoC link ("owner/repo"); otherwise the label without its "PoC – " prefix."""
    found = re.match(r"https?://(?:www\.)?github\.com/([^/?#]+)/([^/?#]+)", link.url)
    if found:
        return f"{found[1]}/{found[2]}"
    name = re.sub(r"^(?:PoC|Exploit)(?: \(unverified\))?\s*[–-]\s*", "", link.label)
    return re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", name) or link.label


def headline(msg: Message) -> str:
    product = msg.product or msg.watch_name
    if msg.escalated_from is not None:
        return f"{msg.escalated_from.name} → {msg.level.name}{SEP}{product}"
    return f"{msg.level.name}{SEP}{product}"


# ---------------------------------------------------------------- Telegram (parse_mode=HTML)


def _e(text: str) -> str:
    return html.escape(text, quote=False)


def _line(icon: str, label: str, value: str = "") -> str:
    """ "📊 <b>CVSS</b> 9.1" – icon, bold label, plain (already escaped) value."""
    return f"{icon} <b>{_e(label)}</b>" + (f" {value}" if value else "")


def telegram_text(msg: Message, *, what: str | None = None, today: date | None = None) -> str:
    what = msg.what if what is None else what
    icon = "⬆️" if msg.escalated_from is not None else msg.icon
    blocks: list[list[str]] = [[f"{icon} <b>{_e(headline(msg))}</b>", _e(display_title(msg))]]

    # first line of the facts, after a blank line: never read as part of the title
    risk = [
        f"{icon_} <b>{_e(label)}</b>" + (f"{' ' if label.endswith(':') else SEP}{_e(text)}" if text else "")
        for icon_, label, text in novelty_lines(msg, today)
    ]
    risk.append(f"{ICON['id']} <code>{_e(msg.key)}</code>")
    scores = []
    if msg.cvss_value:
        scores.append(f"<b>CVSS</b> {_e(msg.cvss_value)}")
    if epss := epss_text(msg):
        rank = epss_rank(msg)
        scores.append(f"<b>EPSS</b> {_e(epss)}" + (f" ({_e(rank)})" if rank else ""))
    if scores:
        risk.append(f"{ICON['score']} " + SEP.join(scores))
    if sig := signal(msg):
        risk.append(f"{sig[0]} <b>{_e(sig[1])}</b>")
    if msg.attack:
        risk.append(_line(ICON["attack"], "Attack:", _e(msg.attack)))
    if msg.cwe:
        risk.append(_line(ICON["cwe"], "Type:", _e(msg.cwe)))
    if when := deadline(msg, today):
        rel = time_left(msg, today)
        risk.append(_line(ICON["deadline"], f"{when[0]}:", _e(when[1]) + (f"{SEP}{_e(rel)}" if rel else "")))
    if msg.action:
        risk.append(_line(ICON["action"], "Action:", _e(msg.action)))
    blocks.append(risk)

    if msg.affected:
        if len(msg.affected) == 1 and not msg.affected_more:  # one entry fits on the label line
            where = [_line(ICON["affected"], "Affected:", _e(msg.affected[0]))]
        else:
            where = [_line(ICON["affected"], "Affected")]
            where += [f"• {_e(a)}" for a in msg.affected]
            if msg.affected_more:
                where.append(f"• +{msg.affected_more} more")
        if msg.fixed_in:
            where.append(_line(ICON["fixed"], "Fixed in:", _e(", ".join(msg.fixed_in))))
        blocks.append(where)
    elif msg.fixed_in:
        blocks.append([_line(ICON["fixed"], "Fixed in:", _e(", ".join(msg.fixed_in)))])
    if msg.installed:
        blocks[-1].append(_line("🖥", "Yours:", _e(msg.installed)))

    if msg.tags:
        blocks.append([_line(ICON["why"], "Priority:", _e(SEP.join(msg.tags)))])
    if what:
        blocks.append([f"<blockquote expandable>{_e(_short(what, SUMMARY_TELEGRAM))}</blockquote>"])
    if msg.test:
        blocks.append([f"<i>{ICON['test']} {_e(TEST_NOTE)}</i>"])
    return "\n\n".join("\n".join(b) for b in blocks)


def _button(link: Link, limit: int = 40) -> dict[str, str]:
    return {"text": f"{link_icon(link.label)} {link.label}"[:limit], "url": link.url}


def telegram_buttons(msg: Message) -> list[list[dict[str, str]]]:
    """Two rows: the primary source and the PoC side by side, then up to three more links."""
    rows: list[list[dict[str, str]]] = []
    first: list[dict[str, str]] = []
    if msg.primary:
        first.append(_button(msg.primary, 40))
    if msg.exploits:
        poc = msg.exploits[0]
        name = poc.label if poc.verified else f"PoC: {poc_name(poc)}"
        first.append({"text": f"{ICON['poc']} {name}"[:40], "url": poc.url})
    if first:
        rows.append(first)
    others = [_button(link, 30) for link in msg.links if link != msg.primary][:3]
    if others:
        rows.append(others)
    return rows


def telegram_payload(
    msg: Message,
    *,
    silent: bool = False,
    preview: bool = False,
    actions: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    text = telegram_text(msg)
    if len(text) > TELEGRAM_LIMIT:
        text = telegram_text(msg, what="")[:TELEGRAM_LIMIT]
    payload: dict[str, Any] = {
        "text": text,
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": not preview},
        "disable_notification": silent,
    }
    rows: list[list[dict[str, str]]] = telegram_buttons(msg)
    if actions:
        rows.append(actions)  # Done / Snooze / Mute (ADR-037)
    if rows:
        payload["reply_markup"] = {"inline_keyboard": rows}
    return payload


# ---------------------------------------------------------------- Discord (webhook embeds)

_MD = re.compile(r"([\\*_~`|\[\]()#])")  # ">" only starts a quote at the line start
_LABEL_MD = re.compile(r"([\\*_~`|])")


def _nomention(text: str) -> str:
    return re.sub(r"@(everyone|here)", "@​\\1", text)


def _d(text: str) -> str:
    """Escape markdown and break mass mentions (allowed_mentions is also empty)."""
    return _nomention(re.sub(r"(?m)^(\s*)>", r"\1\\>", _MD.sub(r"\\\1", text)))


def _dl(link: Link, label: str | None = None) -> str:
    # Inside a masked link Discord shows escaped "(" ")" "#" literally ("Patch \(host\)"), so those
    # are dropped or left as they are; only emphasis characters are escaped.
    text = re.sub(r"\s*\((.*?)\)", r" \1", label if label is not None else link.label)
    text = re.sub(r"[\[\]()]", "", text).strip()
    return f"[{_nomention(_LABEL_MD.sub(r'\\\1', text))}]({link.url.replace(')', '%29')})"


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _field(name: str, value: str, *, inline: bool = True) -> dict[str, Any]:
    return {"name": _cut(name, 256), "value": _cut(value or NONE, 1024), "inline": inline}


def _link_list(links: list[Link]) -> str:
    return SEP.join(f"{link_icon(x.label)} {_dl(x)}" for x in links)


def discord_payload(
    msg: Message,
    *,
    username: str,
    avatar_url: str | None = None,
    role_id: str | None = None,
    icon_url: str | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    icon = "⬆️" if msg.escalated_from is not None else msg.icon
    sig = signal(msg)
    when = deadline(msg, today)
    rel = time_left(msg, today)
    when_text = NONE
    if when:
        when_text = (f"⚠️ {when[0].lower()} " if when[0].startswith("Overdue") else "") + f"**{_d(when[1])}**"
        if rel:
            when_text += f"\n{_d(rel)}"

    fields = [
        _field(f"{ICON['id']} {_id_label(msg.key)}", f"`{msg.key}`"),
        _field(f"{ICON['score']} CVSS", _d(msg.cvss_value or NONE)),
        _field(
            f"{ICON['epss']} EPSS", _d("\n".join(x for x in (epss_text(msg), epss_rank(msg)) if x) or NONE)
        ),
        _field(f"{sig[0] if sig else '💣'} Exploit", _d(sig[1]) if sig else "none known"),
        _field(
            f"{ICON['deadline']} {when[0] if when and not when[0].startswith('Overdue') else 'Patch by'}",
            when_text,
        ),
        _field(f"{ICON['why']} Priority", "\n".join(_d(t) for t in msg.tags) or NONE),
        _field(
            f"{ICON['attack']} Attack",
            "\n".join(_d(w) for w in msg.attack.split(SEP)) if msg.attack else NONE,
        ),
        _field(f"{ICON['cwe']} Type", _d(msg.cwe) if msg.cwe else NONE),
        _field(f"{ICON['published']} Published", _d(_day(msg.published, today)) if msg.published else NONE),
    ]
    if msg.action:
        fields.append(_field(f"{ICON['action']} Action", _d(msg.action), inline=False))
    if msg.affected or msg.fixed_in:
        rows = [f"• {_d(a)}" for a in msg.affected]
        if msg.affected_more:
            rows.append(f"• +{msg.affected_more} more")
        if msg.fixed_in:
            rows.append(f"{ICON['fixed']} **Fixed in:** {_d(', '.join(msg.fixed_in))}")
        if msg.installed:
            rows.append(f"🖥 **Yours:** {_d(msg.installed)}")
        fields.append(_field(f"{ICON['affected']} Affected", "\n".join(rows), inline=False))
    # Links fit on one line each, so they share one field with an empty name instead of two
    # fields whose names would take a line of their own.
    tail = []
    if msg.exploits:
        poc = msg.exploits[0]
        if poc.verified:
            tail.append(f"{ICON['poc']} **Exploit:** {_dl(poc, poc.label)}{SEP}*isolated VM only*")
        else:
            tail.append(
                f"{ICON['poc']} **PoC:** {_dl(poc, poc_name(poc))}{SEP}*unverified, isolated VM only*"
            )
    links = ([msg.primary] if msg.primary else []) + [x for x in msg.links if x != msg.primary]
    if links:
        tail.append(f"🔗 **Links:** {_link_list(links)}")
    if tail:
        fields.append(_field(BLANK, "\n".join(tail), inline=False))

    embed: dict[str, Any] = {
        "author": {"name": _cut(_nomention(f"{icon} {headline(msg)}"), 256)},
        "title": _cut(_nomention(display_title(msg)), 256),
        "color": DISCORD_COLORS.get(msg.level, 0x8B8D98),
        "fields": fields,
        "footer": {"text": f"Waldo{SEP}{TEST_NOTE}" if msg.test else "Waldo"},
        "timestamp": datetime.now(UTC).isoformat(),
    }
    news = "\n".join(
        f"{icon_} **{_d(label)}**" + (f"{' ' if label.endswith(':') else SEP}{_d(text)}" if text else "")
        for icon_, label, text in novelty_lines(msg, today)
    )
    summary = _d(_short(msg.what, SUMMARY_DISCORD)) if msg.what else ""
    embed["description"] = _cut(news + (f"\n\n{summary}" if summary else ""), 4096)
    if msg.primary:
        embed["url"] = msg.primary.url
    if icon_url:
        embed["footer"]["icon_url"] = icon_url
    payload: dict[str, Any] = {"username": username, "embeds": [embed], "allowed_mentions": {"parse": []}}
    if avatar_url:
        payload["avatar_url"] = avatar_url
    if role_id:
        payload["content"] = f"<@&{role_id}>"
        payload["allowed_mentions"] = {"parse": [], "roles": [role_id]}
    return payload


# ---------------------------------------------------------------- exploit feed posts (ADR-025)


def _age(stamp: str | None) -> str | None:
    if not stamp:
        return None
    try:
        delta = datetime.now(UTC) - datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    hours = int(delta.total_seconds() // 3600)
    if hours < 48:
        return f"{max(hours, 0)} h old"
    days = hours // 24
    return f"{days} d old" if days < 60 else stamp[:10]


def _repo_facts(repo: Repo) -> str:
    parts = []
    if repo.stars:
        parts.append(f"★{repo.stars}")
    if age := _age(repo.created_at):
        parts.append(age)
    if repo.archived:
        parts.append("archived")
    return SEP.join(parts)


def _post_facts(post: ExploitPost) -> list[str]:
    parts = []
    if post.cvss is not None:
        parts.append(f"CVSS {post.cvss:.1f}")
    if post.epss is not None and post.epss >= 0.01:
        parts.append(f"EPSS {post.epss:.0%}")
    if post.kev:
        parts.append("in CISA KEV")
    if post.published:
        parts.append(f"published {post.published}")
    return parts


def _post_headline(post: ExploitPost) -> str:
    return f"New PoC{SEP}{post.key}" + (f"{SEP}{', '.join(post.stack)}" if post.stack else "")


def _post_epss(post: ExploitPost) -> str | None:
    if post.epss is None:
        return None
    return f"{post.epss:.0%}" if post.epss >= 0.01 else "<1%"


def telegram_exploit_text(post: ExploitPost) -> str:
    blocks: list[list[str]] = [[f"💣 <b>{_e(_post_headline(post))}</b>"]]
    if post.title != post.key:
        blocks[0].append(_e(post.title))

    risk = [f"{ICON['id']} <code>{_e(post.key)}</code>"]
    scores = []
    if post.cvss is not None:
        scores.append(f"<b>CVSS</b> {post.cvss:.1f}")
    if epss := _post_epss(post):
        scores.append(f"<b>EPSS</b> {_e(epss)}")
    if scores:
        risk.append(f"{ICON['score']} " + SEP.join(scores))
    if post.kev:
        risk.append(f"{ICON['kev']} <b>In CISA KEV</b>")
    if post.published:
        risk.append(_line(ICON["published"], "Published:", _e(post.published)))
    if post.stack:
        risk.append(_line(ICON["why"], "Your stack:", _e(", ".join(post.stack))))
    else:
        risk.append(_line(ICON["why"], "Why:", _e(post.reason)))
    blocks.append(risk)

    repos = [_line(ICON["poc"], "Repositories"), f"<i>{_e(UNTRUSTED)}</i>"]
    for repo in post.repos:
        meta = _repo_facts(repo)
        link = f'<a href="{html.escape(repo.pinned_url, quote=True)}">{_e(repo.full_name)}</a>'
        repos.append(f"• {link}" + (f"{SEP}{_e(meta)}" if meta else ""))
    if post.more_repos:
        repos.append(f"• +{post.more_repos} more in the index")
    blocks.append(repos)

    if post.summary:
        blocks.append([f"<blockquote expandable>{_e(_short(post.summary, SUMMARY_TELEGRAM))}</blockquote>"])
    if post.test:
        blocks.append([f"<i>{ICON['test']} {_e(TEST_NOTE)}</i>"])
    return "\n\n".join("\n".join(b) for b in blocks)


def _post_links(post: ExploitPost) -> list[Link]:
    links = []
    if post.key.startswith("CVE-"):
        links += [
            Link("CVE", f"https://www.cve.org/CVERecord?id={post.key}"),
            Link("NVD", f"https://nvd.nist.gov/vuln/detail/{post.key}"),
        ]
    if post.index_url:
        links.append(Link("All PoCs", post.index_url))
    return links


def telegram_exploit_payload(post: ExploitPost, *, silent: bool = True) -> dict[str, Any]:
    text = telegram_exploit_text(post)
    if len(text) > TELEGRAM_LIMIT:
        post.summary = None
        text = telegram_exploit_text(post)[:TELEGRAM_LIMIT]
    rows: list[list[dict[str, str]]] = []
    if post.repos:
        rows.append(
            [{"text": f"{ICON['poc']} PoC: {post.repos[0].full_name}"[:60], "url": post.repos[0].pinned_url}]
        )
    if more := [_button(x, 30) for x in _post_links(post)]:
        rows.append(more)
    payload: dict[str, Any] = {
        "text": text,
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
        "disable_notification": silent,
    }
    if rows:
        payload["reply_markup"] = {"inline_keyboard": rows}
    return payload


def _ordinal(n: int) -> str:
    return f"{n + 1}{'nd' if n + 1 == 2 else 'rd' if n + 1 == 3 else 'th'}"


def telegram_followup_payload(
    key: str, repos: list[Repo], number: int, *, silent: bool = True
) -> dict[str, Any]:
    """A later PoC for a CVE already posted: a short reply under the first post (ADR-065)."""
    what = "Another PoC" if len(repos) == 1 else f"{len(repos)} more PoCs"
    lines = [
        f"➕ <b>{_e(what)}{SEP}{_e(key)}</b> <i>({_e(_ordinal(number))} post)</i>",  # noqa: RUF001
        f"<i>{_e(UNTRUSTED)}</i>",
    ]
    for repo in repos:
        meta = _repo_facts(repo)
        link = f'<a href="{html.escape(repo.pinned_url, quote=True)}">{_e(repo.full_name)}</a>'
        lines.append(f"• {link}" + (f"{SEP}{_e(meta)}" if meta else ""))
    payload: dict[str, Any] = {
        "text": "\n".join(lines),
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
        "disable_notification": silent,
    }
    if repos:
        first = repos[0]
        payload["reply_markup"] = {
            "inline_keyboard": [
                [{"text": f"{ICON['poc']} PoC: {first.full_name}"[:60], "url": first.pinned_url}]
            ]
        }
    return payload


def discord_followup_payload(
    key: str, repos: list[Repo], number: int, *, username: str, avatar_url: str | None = None
) -> dict[str, Any]:
    what = "Another PoC" if len(repos) == 1 else f"{len(repos)} more PoCs"
    rows = []
    for repo in repos:
        meta = _repo_facts(repo)
        rows.append(f"• {_dl(Link(repo.full_name, repo.pinned_url))}" + (f"{SEP}{_d(meta)}" if meta else ""))
    rows.append(f"*{_d(UNTRUSTED)}*")
    embed = {
        "author": {"name": _cut(_nomention(f"➕ {what}{SEP}{key} ({_ordinal(number)} post)"), 256)},  # noqa: RUF001
        "description": _cut("\n".join(rows), 4000),
        "color": EXPLOIT_COLOR,
        "footer": {"text": f"Waldo{SEP}never runs or extracts PoC code"},
        "timestamp": datetime.now(UTC).isoformat(),
    }
    payload: dict[str, Any] = {"username": username, "embeds": [embed], "allowed_mentions": {"parse": []}}
    if avatar_url:
        payload["avatar_url"] = avatar_url
    return payload


def discord_exploit_payload(
    post: ExploitPost, *, username: str, avatar_url: str | None = None, icon_url: str | None = None
) -> dict[str, Any]:
    fields = [
        _field(f"{ICON['id']} {_id_label(post.key)}", f"`{post.key}`"),
        _field(f"{ICON['score']} CVSS", f"{post.cvss:.1f}" if post.cvss is not None else NONE),
        _field(f"{ICON['epss']} EPSS", _d(_post_epss(post) or NONE)),
        _field(f"{ICON['kev']} CISA KEV", "yes" if post.kev else "no"),
        _field(f"{ICON['published']} Published", _d(post.published or NONE)),
        _field(
            f"{ICON['why']} " + ("Your stack" if post.stack else "Why"),
            _d(", ".join(post.stack) if post.stack else post.reason),
        ),
    ]
    rows = []
    for repo in post.repos:
        meta = _repo_facts(repo)
        rows.append(f"• {_dl(Link(repo.full_name, repo.pinned_url))}" + (f"{SEP}{_d(meta)}" if meta else ""))
    if post.more_repos:
        rows.append(f"• +{post.more_repos} more in the index")
    rows.append(f"*{_d(UNTRUSTED)}*")
    fields.append(_field(f"{ICON['poc']} Repositories", "\n".join(rows), inline=False))
    if links := _post_links(post):
        fields.append(_field(BLANK, f"🔗 **Links:** {_link_list(links)}", inline=False))
    footer = f"Waldo{SEP}never runs or extracts PoC code" + (f"{SEP}{TEST_NOTE}" if post.test else "")
    embed: dict[str, Any] = {
        "author": {"name": _cut(_nomention(f"💣 {_post_headline(post)}"), 256)},
        "title": _cut(_nomention(post.title if post.title != post.key else post.key), 256),
        "color": EXPLOIT_COLOR,
        "fields": fields,
        "footer": {"text": footer},
        "timestamp": datetime.now(UTC).isoformat(),
    }
    if post.summary:
        embed["description"] = _cut(_d(_short(post.summary, SUMMARY_DISCORD)), 4096)
    if post.key.startswith("CVE-"):
        embed["url"] = f"https://nvd.nist.gov/vuln/detail/{post.key}"
    if icon_url:
        embed["footer"]["icon_url"] = icon_url
    payload: dict[str, Any] = {"username": username, "embeds": [embed], "allowed_mentions": {"parse": []}}
    if avatar_url:
        payload["avatar_url"] = avatar_url
    return payload


# ---------------------------------------------------------------- grouped instant messages (ADR-033)

GROUP_SHOWN = 15  # lines in a grouped message; the rest is counted
GROUP_TITLE = 60


def _group_counts(msgs: list[Message]) -> str:
    new = sum(1 for m in msgs if m.novelty == "new")
    old = len(msgs) - new
    parts = [f"{new} new CVEs"] if new else []
    if old:
        parts.append(f"{old} updated records")
    return ", ".join(parts)


def _group_order(msgs: list[Message]) -> list[Message]:
    """Exploited first, then the highest CVSS."""
    return sorted(msgs, key=lambda m: (signal(m) is None, -float(m.cvss_value or 0), m.key))


def _group_deadline(msgs: list[Message], today: date | None) -> str | None:
    dated = [m for m in msgs if m.patch_by is not None]
    if not dated:
        return None
    first = min(dated, key=lambda m: m.patch_by or date.max)
    when = deadline(first, today)
    rel = time_left(first, today)
    return f"{when[0]}: {when[1]}" + (f"{SEP}{rel}" if rel else "") if when else None


def _group_url(msg: Message) -> str:
    if msg.primary:
        return msg.primary.url
    return f"https://nvd.nist.gov/vuln/detail/{msg.key}" if msg.key.startswith("CVE-") else ""


def telegram_group_payload(
    msgs: list[Message], *, silent: bool = False, today: date | None = None
) -> dict[str, Any]:
    msgs = _group_order(msgs)
    top = msgs[0]
    lines = [f"{top.icon} <b>{_e(headline(top))}</b>", f"<b>{_e(_group_counts(msgs))}</b>", ""]
    if when := _group_deadline(msgs, today):
        lines.append(f"{ICON['deadline']} <b>{_e(when.split(': ', 1)[0])}:</b> {_e(when.split(': ', 1)[1])}")
    if top.tags:
        lines.append(_line(ICON["why"], "Priority:", _e(SEP.join(top.tags))))
    lines.append("")
    for m in msgs[:GROUP_SHOWN]:
        url = _group_url(m)
        key = f'<a href="{html.escape(url, quote=True)}">{_e(m.key)}</a>' if url else _e(m.key)
        facts = [f"CVSS {m.cvss_value}"] if m.cvss_value else []
        if sig := signal(m):
            facts.insert(0, f"{sig[0]} {sig[1]}")
        tail = f"{SEP}{SEP.join(facts)}" if facts else ""
        lines.append(f"• {key} {_e(cut_words(display_title(m), GROUP_TITLE))}{_e(tail)}")
    if len(msgs) > GROUP_SHOWN:
        lines.append(f"• +{len(msgs) - GROUP_SHOWN} more: waldo findings")
    return {
        "text": "\n".join(lines)[:TELEGRAM_LIMIT],
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
        "disable_notification": silent,
    }


def discord_group_payload(
    msgs: list[Message], *, username: str, avatar_url: str | None = None, role_id: str | None = None,
    icon_url: str | None = None, today: date | None = None,
) -> dict[str, Any]:  # fmt: skip
    msgs = _group_order(msgs)
    top = msgs[0]
    rows = []
    if when := _group_deadline(msgs, today):
        rows.append(f"{ICON['deadline']} **{_d(when)}**")
    if top.tags:
        rows.append(f"{ICON['why']} **Priority:** {_d(SEP.join(top.tags))}")
    if rows:
        rows.append("")
    for m in msgs[:GROUP_SHOWN]:
        url = _group_url(m)
        key = _dl(Link(m.key, url)) if url else m.key
        facts = [f"CVSS {m.cvss_value}"] if m.cvss_value else []
        if sig := signal(m):
            facts.insert(0, f"{sig[0]} {sig[1]}")
        tail = f"{SEP}{SEP.join(facts)}" if facts else ""
        rows.append(f"• {key} {_d(cut_words(display_title(m), GROUP_TITLE))}{_d(tail)}")
    if len(msgs) > GROUP_SHOWN:
        rows.append(f"• +{len(msgs) - GROUP_SHOWN} more: waldo findings")
    embed: dict[str, Any] = {
        "author": {"name": _cut(_nomention(f"{top.icon} {headline(top)}"), 256)},
        "title": _group_counts(msgs),
        "description": _cut("\n".join(rows), 4096),
        "color": DISCORD_COLORS.get(top.level, 0x8B8D98),
        "footer": {"text": "Waldo"},
        "timestamp": datetime.now(UTC).isoformat(),
    }
    if icon_url:
        embed["footer"]["icon_url"] = icon_url
    payload: dict[str, Any] = {"username": username, "embeds": [embed], "allowed_mentions": {"parse": []}}
    if avatar_url:
        payload["avatar_url"] = avatar_url
    if role_id:
        payload["content"] = f"<@&{role_id}>"
        payload["allowed_mentions"] = {"parse": [], "roles": [role_id]}
    return payload
