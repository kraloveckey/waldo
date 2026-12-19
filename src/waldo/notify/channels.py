"""Senders: Telegram Bot API, Discord webhooks and bot (ADR-071), email, Google Chat (ADR-079).

Errors never include URLs or tokens. ``SendError.retry_after`` carries the API's rate-limit wait;
``permanent`` marks errors that retrying will not fix (bad token, unknown chat, malformed payload).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx

from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel

TELEGRAM_API = "https://api.telegram.org"
TIMEOUT = httpx.Timeout(20.0, connect=10.0)


class SendError(RuntimeError):
    def __init__(self, message: str, *, permanent: bool = False, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.permanent = permanent
        self.retry_after = retry_after


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def not_configured(channel: TelegramChannel | DiscordChannel | Any) -> str | None:
    """Why this channel cannot send right now, or None if it can."""
    if not channel.active:
        return "inactive"
    if isinstance(channel, TelegramChannel):
        if not channel.bot_token.get_secret_value() or not channel.chat_id:
            return "bot_token / chat_id not set"
        return None
    if isinstance(channel, DiscordChannel):
        return (
            None
            if channel.uses_bot or channel.webhook
            else "webhook_url (or bot_token and channel_id) not set"
        )
    if isinstance(channel, EmailChannel):
        return None if channel.smtp.host else "smtp.host not set"
    if isinstance(channel, GoogleChatChannel):
        return None if channel.webhook else "webhook_url not set"
    return f"channel type {channel.type!r} cannot send yet"


def telegram_call(client: httpx.Client, token: str, method: str, body: dict[str, Any]) -> dict[str, Any]:
    try:
        response = client.post(f"{TELEGRAM_API}/bot{token}/{method}", json=body, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise SendError(f"telegram {method}: {type(exc).__name__}") from None
    data = _json(response)
    if response.status_code == 429:
        wait = float((data.get("parameters") or {}).get("retry_after", 30))
        raise SendError("telegram: rate limited", retry_after=wait)
    if not data.get("ok"):
        description = str(data.get("description", ""))[:200]
        permanent = response.status_code in (400, 401, 403, 404)
        raise SendError(f"telegram {method} HTTP {response.status_code}: {description}", permanent=permanent)
    raw = data.get("result")
    return raw if isinstance(raw, dict) else {"items": raw}


def send_telegram(
    client: httpx.Client,
    channel: TelegramChannel,
    payload: dict[str, Any],
    *,
    topic: str | None = None,
    reply_to: str | None = None,
) -> str:
    body = {"chat_id": channel.chat_id, **payload}
    if topic:
        thread = channel.topics.get(topic, "")
        if not thread.lstrip("-").isdigit():
            raise SendError(
                f"telegram topic {topic!r} has no numeric id (set it in the env file)", permanent=True
            )
        body["message_thread_id"] = int(thread)
    if reply_to and reply_to.isdigit():
        body["reply_parameters"] = {"message_id": int(reply_to), "allow_sending_without_reply": True}
    result = telegram_call(client, channel.bot_token.get_secret_value(), "sendMessage", body)
    return str(result.get("message_id", ""))


def send_telegram_file(
    client: httpx.Client,
    channel: TelegramChannel,
    name: str,
    content: bytes,
    caption: str,
    *,
    topic: str | None = None,
    thread: int | None = None,
) -> str:
    """A document (the dashboard page) with an HTML caption, into a topic or a thread id."""
    data: dict[str, Any] = {"chat_id": channel.chat_id, "caption": caption[:1024], "parse_mode": "HTML"}
    if topic:
        value = channel.topics.get(topic, "")
        if not value.lstrip("-").isdigit():
            raise SendError(
                f"telegram topic {topic!r} has no numeric id (set it in the env file)", permanent=True
            )
        data["message_thread_id"] = value
    elif thread:
        data["message_thread_id"] = str(thread)
    token = channel.bot_token.get_secret_value()
    try:
        response = client.post(f"{TELEGRAM_API}/bot{token}/sendDocument", data=data,
                               files={"document": (name, content, "text/html")}, timeout=60.0)  # fmt: skip
    except httpx.HTTPError as exc:
        raise SendError(f"telegram sendDocument: {type(exc).__name__}") from None
    body = _json(response)
    if not body.get("ok"):
        permanent = response.status_code in (400, 401, 403, 404)
        reason = str(body.get("description", ""))[:200]
        raise SendError(f"telegram sendDocument HTTP {response.status_code}: {reason}", permanent=permanent)
    return str((body.get("result") or {}).get("message_id", ""))


DISCORD_API = "https://discord.com/api/v10"
WEBHOOK_ONLY = ("username", "avatar_url", "thread_name")


def discord_bot_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bot {token}", "User-Agent": "DiscordBot (waldo, 1.0)"}


def _discord_target(channel: DiscordChannel) -> tuple[str, dict[str, str]]:
    """Where a message goes: the bot's channel endpoint, or the webhook (?wait=true for the id)."""
    if channel.uses_bot:
        assert channel.bot_token is not None
        token = channel.bot_token.get_secret_value()
        return f"{DISCORD_API}/channels/{channel.channel_id}/messages", discord_bot_headers(token)
    url = channel.webhook
    return url + ("&" if "?" in url else "?") + "wait=true", {}


def _discord_body(channel: DiscordChannel, payload: dict[str, Any], reply_to: str | None) -> dict[str, Any]:
    if not channel.uses_bot:
        # a webhook message cannot carry buttons or reply to another message
        return {k: v for k, v in payload.items() if k != "components"}
    body = {k: v for k, v in payload.items() if k not in WEBHOOK_ONLY}
    if reply_to:
        body["message_reference"] = {"message_id": reply_to, "fail_if_not_exists": False}
    return body


def _discord_answer(response: httpx.Response, what: str) -> str:
    data = _json(response)
    if response.status_code == 429:
        raise SendError(f"{what}: rate limited", retry_after=float(data.get("retry_after", 5)))
    if response.status_code >= 400:
        message = str(data.get("message", ""))[:200]
        permanent = response.status_code in (400, 401, 403, 404)
        raise SendError(f"{what} HTTP {response.status_code}: {message}", permanent=permanent)
    return str(data.get("id", ""))


def send_discord_file(
    client: httpx.Client, channel: DiscordChannel, name: str, content: bytes, text: str
) -> str:
    url, headers = _discord_target(channel)
    payload = _discord_body(
        channel,
        {"username": channel.username, "content": text[:2000], "allowed_mentions": {"parse": []}},
        None,
    )
    try:
        response = client.post(url, data={"payload_json": json.dumps(payload)}, headers=headers,
                               files={"files[0]": (name, content, "text/html")}, timeout=60.0)  # fmt: skip
    except httpx.HTTPError as exc:
        raise SendError(f"discord: {type(exc).__name__}") from None
    return _discord_answer(response, "discord")


def send_discord(
    client: httpx.Client, channel: DiscordChannel, payload: dict[str, Any], reply_to: str | None = None
) -> str:
    """Post a message; with the bot (ADR-071) buttons go along and ``reply_to`` makes it a reply."""
    url, headers = _discord_target(channel)
    try:
        response = client.post(url, json=_discord_body(channel, payload, reply_to), headers=headers,
                               timeout=TIMEOUT)  # fmt: skip
    except httpx.HTTPError as exc:
        raise SendError(f"discord: {type(exc).__name__}") from None
    return _discord_answer(response, "discord")


# ---------------------------------------------------------------- email (ADR-043)


def _plain(html_text: str) -> str:
    import html as html_lib
    import re

    text = re.sub(r'<a href="([^"]+)">([^<]+)</a>', r"\2 (\1)", html_text)
    return html_lib.unescape(re.sub(r"<[^>]+>", "", text))


def logo_png() -> bytes:
    from importlib.resources import files

    return files("waldo").joinpath("data/logo-email.png").read_bytes()


def email_parts(payload: dict[str, Any], logo_cid: str | None = None) -> tuple[str, str, str]:
    """(subject, html, plain) from a Telegram-style payload: the same text, link buttons as a list."""
    import re

    text = str(payload["text"]).replace("<blockquote expandable>", "<blockquote>")
    links = [
        b
        for row in (payload.get("reply_markup") or {}).get("inline_keyboard", [])
        for b in row
        if b.get("url")
    ]
    first = _plain(text.split("\n", 1)[0]).strip()
    subject = "[Waldo] " + re.sub(r"\s+", " ", first)[:150]
    from waldo.notify.email_html import render

    html_doc = render(text, links, logo_cid)  # a laid-out card, not the chat text as is (ADR-074)
    plain = _plain(text) + ("\n\n" + "\n".join(f"{b['text']}: {b['url']}" for b in links) if links else "")
    return subject, html_doc, plain


def send_email(
    channel: EmailChannel, payload: dict[str, Any], attachments: list[tuple[str, bytes, str]] | None = None
) -> str:
    """SMTP with STARTTLS or TLS; errors never carry the password. ``attachments``: (name, bytes, mime)."""
    import smtplib
    import ssl
    from email.message import EmailMessage
    from email.utils import make_msgid

    logo_cid = make_msgid(domain="waldo")[1:-1] if channel.logo else None
    subject, html_doc, plain = email_parts(payload, logo_cid)
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, channel.from_, ", ".join(channel.to)
    msg["Message-ID"] = make_msgid(domain=channel.from_.rsplit("@", 1)[-1].strip(">") or "waldo")
    if channel.list_id:
        msg["List-Id"] = channel.list_id
    msg.set_content(plain)
    msg.add_alternative(html_doc, subtype="html")
    if logo_cid:  # inline, so mail clients show it without loading remote images
        html_part = msg.get_body(("html",))
        assert isinstance(html_part, EmailMessage)
        html_part.add_related(logo_png(), "image", "png", cid=f"<{logo_cid}>", filename="waldo.png")
    for name, content, mime in attachments or []:
        main, _, sub = mime.partition("/")
        msg.add_attachment(content, maintype=main, subtype=sub, filename=name)
    smtp = channel.smtp
    context = ssl.create_default_context()
    try:
        if smtp.tls == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=20, context=context)
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=20)
        with server:
            if smtp.tls == "starttls":
                server.starttls(context=context)
            if smtp.user and smtp.password:
                server.login(smtp.user, smtp.password.get_secret_value())
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise SendError("email: login rejected (smtp.user / password)", permanent=True) from None
    except smtplib.SMTPRecipientsRefused:
        raise SendError("email: recipients refused", permanent=True) from None
    except (smtplib.SMTPException, OSError) as exc:
        raise SendError(f"email: {type(exc).__name__}") from None
    return str(msg["Message-ID"])


def send_text(
    client: httpx.Client,
    channel: EmailChannel | GoogleChatChannel,
    payload: dict[str, Any],
    reply_to: str | None = None,
) -> str:
    """The channels that take the Telegram text as it is and render it themselves."""
    if isinstance(channel, GoogleChatChannel):
        return send_google_chat(client, channel, payload, reply_to=reply_to)
    return send_email(channel, payload)


# ---------------------------------------------------------------- Google Chat (ADR-079)

GCHAT_MAX_BYTES = 30_000  # the API takes 32,000 per message
# private-use characters stand for markup while feed text is unescaped, so a "<" in a title can
# never open a Chat link of its own
_OPEN, _CLOSE, _BAR = "\ue000", "\ue001", "\ue002"
_LT = "\u2039"  # a "<" from feed text: only "<" can open a link or a mention in Chat


def _chat_markup(html_text: str) -> str:
    """Telegram HTML to Chat markup: *bold*, _italic_, ~strike~, `code`, > quote, <url|text>."""
    import html as html_lib
    import re

    def quote(m: re.Match[str]) -> str:
        return "\n".join("> " + line for line in m.group(1).strip("\n").split("\n"))

    def link(m: re.Match[str]) -> str:
        url = html_lib.unescape(m.group(1))
        label = re.sub(r"<[^>]+>", "", m.group(2))
        label = html_lib.unescape(label).replace("|", "/").replace("<", _LT).replace(">", "")
        url = url.replace("|", "%7C").replace("<", "%3C").replace(">", "%3E")
        return f"{_OPEN}{url}{_BAR}{label}{_CLOSE}"

    def wrap(mark: str) -> Callable[[re.Match[str]], str]:
        def inner(m: re.Match[str]) -> str:
            body = m.group(1)
            core = body.strip()
            if not core:
                return body
            lead, trail = body[: len(body) - len(body.lstrip())], body[len(body.rstrip()) :]
            return f"{lead}{mark}{core}{mark}{trail}"

        return inner

    text = re.sub(r"<blockquote[^>]*>(.*?)</blockquote>", quote, html_text, flags=re.S)
    text = re.sub(r'<a href="([^"]*)">(.*?)</a>', link, text, flags=re.S)
    text = re.sub(r"<pre[^>]*>(.*?)</pre>", lambda m: f"```\n{m.group(1)}\n```", text, flags=re.S)
    text = re.sub(r"<b>(.*?)</b>", wrap("*"), text, flags=re.S)
    text = re.sub(r"<i>(.*?)</i>", wrap("_"), text, flags=re.S)
    text = re.sub(r"<s>(.*?)</s>", wrap("~"), text, flags=re.S)
    text = re.sub(r"<code>(.*?)</code>", wrap("`"), text, flags=re.S)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"<(?=[A-Za-z/!])", _LT, html_lib.unescape(text))  # "< 7.2.4" stays as it is
    return text.replace(_OPEN, "<").replace(_BAR, "|").replace(_CLOSE, ">")


def gchat_text(payload: dict[str, Any]) -> str:
    """The message text: the Telegram text in Chat markup, link buttons as lines at the end."""
    text = _chat_markup(str(payload["text"]))
    links = [
        b
        for row in (payload.get("reply_markup") or {}).get("inline_keyboard", [])
        for b in row
        if b.get("url")
    ]
    if links:
        lines = [_chat_markup(f'<a href="{b["url"]}">{b["text"]}</a>') for b in links]
        text += "\n\n" + "  ·  ".join(lines)
    data = text.encode("utf-8")
    if len(data) > GCHAT_MAX_BYTES:
        text = data[: GCHAT_MAX_BYTES - 20].decode("utf-8", "ignore").rstrip() + "\n…"
    return text


def send_google_chat(
    client: httpx.Client, channel: GoogleChatChannel, payload: dict[str, Any], reply_to: str | None = None
) -> str:
    """Post into the space. Returns the thread name, so an escalation can reply in that thread."""
    url = channel.webhook
    body: dict[str, Any] = {"text": gchat_text(payload)}
    if reply_to and channel.threads:
        body["thread"] = {"name": reply_to}
        url += ("&" if "?" in url else "?") + "messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
    try:
        response = client.post(url, json=body, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise SendError(f"google chat: {type(exc).__name__}") from None
    data = _json(response)
    if response.status_code == 429:
        try:
            wait = float(response.headers.get("retry-after", "5"))
        except ValueError:
            wait = 5.0
        raise SendError("google chat: rate limited", retry_after=wait)
    if response.status_code >= 400:
        error = data.get("error")
        message = str(error.get("message", ""))[:200] if isinstance(error, dict) else ""
        permanent = response.status_code in (400, 401, 403, 404)
        raise SendError(f"google chat HTTP {response.status_code}: {message}", permanent=permanent)
    thread = data.get("thread")
    name = thread.get("name") if isinstance(thread, dict) else None
    return str(name or data.get("name") or "")
