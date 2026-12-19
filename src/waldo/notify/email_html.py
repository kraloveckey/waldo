"""A readable HTML email from the same text the chats get (ADR-074).

Waldo writes one message in Telegram's HTML subset; this module lays it out for mail clients:
a coloured header with the level, the lines as an aligned table (icon, label, value), the advisory
text in a quiet box, links as buttons and a small signature. Only inline styles and tables, so
Gmail, Outlook and Apple Mail show the same thing; dark mode keeps the colours readable.

The parsing is by shape, not by content: ``<icon> <b>Label:</b> value`` is a row with a label,
``<icon> <b>Text</b> rest`` a bold row, ``• …`` a list item, a blank line a gap.
"""

from __future__ import annotations

import html
import re

LEVEL_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#64748b",
}
ACCENT = "#7c6fe0"  # the logo's violet: digests, reports, releases
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
TEXT, MUTED, LINE, PAGE = "#1f2328", "#59636e", "#e5e7eb", "#f3f4f6"
LABEL_ROW = re.compile(r"^(\S+)\s+<b>([^<]{1,40}?):</b>\s*(.*)$")
BOLD_ROW = re.compile(r"^(\S+)\s+<b>([^<]+)</b>(.*)$")
QUOTE = re.compile(r"<blockquote[^>]*>(.*?)</blockquote>", re.S)


def accent_for(header: str) -> str:
    plain = re.sub(r"<[^>]+>", "", header)
    return next((color for level, color in LEVEL_COLORS.items() if level in plain), ACCENT)


ROW = "padding:2px 0 2px 26px;text-indent:-26px"  # an icon hangs in the margin, wrapped text lines up
MAX_HTML = 95_000  # Gmail clips a message over 102 KB; past this, lines lose their styles


def _style_inline(text: str) -> str:
    return text.replace("<code>", '<code style="font-family:Menlo,Consolas,monospace;font-size:13px">')


def _row(icon: str, content: str) -> str:
    return f'<div style="{ROW}">{icon}&ensp;{content}</div>'


def _rows(lines: list[str], quotes: list[str], compact: bool = False) -> str:
    out: list[str] = []
    for raw in lines:
        line = raw.strip()
        if line.startswith("\x00Q"):
            body = _style_inline(quotes[int(line[2:])].strip().replace("\n", "<br>"))
            out.append(f'<div style="margin:8px 0;background:{PAGE};border-left:3px solid {LINE};'
                       f'border-radius:6px;padding:12px 14px;color:{MUTED};font-size:13.5px;line-height:1.6">'
                       f"{body}</div>")  # fmt: skip
            continue
        if compact:
            out.append(f"{_style_inline(line)}<br>")
            continue
        if not line:
            out.append('<div style="height:10px"></div>')
        elif m := LABEL_ROW.match(line):
            icon, label, value = m.groups()
            out.append(_row(icon, f'<span style="color:{MUTED}">{label}</span>&nbsp; {_style_inline(value)}'))
        elif m := BOLD_ROW.match(line):
            icon, bold, rest = m.groups()
            out.append(_row(icon, f"<b>{bold}</b>{_style_inline(rest)}"))
        elif line.startswith("•"):
            out.append(f'<div style="{ROW}">&ensp;{_style_inline(line)}</div>')
        else:
            out.append(f'<div style="padding:2px 0">{_style_inline(line)}</div>')
    return "".join(out)


def _buttons(links: list[dict[str, str]]) -> str:
    if not links:
        return ""
    pills = "".join(
        f'<a href="{html.escape(b["url"], quote=True)}" style="display:inline-block;margin:0 6px 8px 0;'
        f"padding:6px 12px;border:1px solid {LINE};border-radius:999px;color:#2f5bd3;text-decoration:none;"
        f'font-size:13px;white-space:nowrap">{b["text"]}</a>'
        for b in links
    )
    return f'<tr><td style="padding:14px 28px 6px 28px">{pills}</td></tr>'


def render(text: str, links: list[dict[str, str]], logo_cid: str | None = None) -> str:
    """The whole HTML document for one message."""
    quotes: list[str] = []

    def keep(match: re.Match[str]) -> str:
        quotes.append(match.group(1))
        return f"\n\x00Q{len(quotes) - 1}\n"

    body = QUOTE.sub(keep, text)
    # "<b>📋 Digest</b>" and "📋 <b>Digest</b>" are the same line: the icon goes in front of the bold
    lines = [re.sub(r"^<b>([^\w\s<]+)\s+", r"\1 <b>", line) for line in body.split("\n")]
    header, rest = lines[0], lines[1:]
    subtitle = ""
    if rest and rest[0].strip() and not LABEL_ROW.match(rest[0]) and not rest[0].startswith("\x00Q"):
        subtitle, rest = rest[0], rest[1:]
    while rest and not rest[0].strip():
        rest = rest[1:]
    color = accent_for(header)
    head = re.sub(r"^\S+\s+", "", header) if re.match(r"^[^\w<]", header) else header
    level, sep, product = re.sub(r"</?b>", "", head).partition(" | ")
    if sep and level.strip() in LEVEL_COLORS:  # "CRITICAL | PHP": the level as a coloured badge
        badge = (f'<span style="display:inline-block;background:{color};color:#ffffff;font-size:11px;'
                 f'font-weight:700;letter-spacing:.06em;border-radius:4px;padding:3px 7px;vertical-align:3px;'
                 f'margin-right:8px">{level.strip()}</span>')  # fmt: skip
        head = badge + product
    sub = (
        f'<div style="margin-top:6px;font-size:14.5px;color:{MUTED}">{_style_inline(subtitle)}</div>'
        if subtitle
        else ""
    )
    logo = (f'<img src="cid:{logo_cid}" alt="Waldo" width="56" height="63" style="display:block;'
            f'margin:0 auto 6px auto;border:0">' if logo_cid else "")  # fmt: skip
    page = (
        f'<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light dark">'
        f'<meta name="supported-color-schemes" content="light dark"></head>'
        f'<body style="margin:0;padding:0;background:{PAGE}">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{PAGE}">'
        f'<tr><td align="center" style="padding:24px 12px">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:680px;'
        f"background:#ffffff;border:1px solid {LINE};border-radius:10px;border-top:4px solid {color};"
        f'font-family:{FONT};font-size:14px;line-height:1.55;color:{TEXT}">'
        f'<tr><td style="padding:22px 28px 6px 28px">'
        f'<div style="font-size:19px;font-weight:650;color:{TEXT}">{_style_inline(head)}</div>{sub}</td></tr>'
        f'<tr><td style="padding:10px 28px 4px 28px;font-size:14px;line-height:22px">{{rows}}</td></tr>'
        f"{_buttons(links)}"
        f'<tr><td align="center" style="padding:18px 28px 20px 28px;border-top:1px solid {LINE};'
        f'color:#9aa1a9;font-size:12px;text-align:center">{logo}Sent by Waldo</td></tr>'
        f"</table></td></tr></table></body></html>"
    )
    doc = page.replace("{rows}", _rows(rest, quotes))
    if len(doc.encode()) > MAX_HTML:  # a very long digest: plain lines, so Gmail shows it whole
        doc = page.replace("{rows}", _rows(rest, quotes, compact=True))
    return doc
