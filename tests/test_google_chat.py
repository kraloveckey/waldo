import json
from datetime import date

import httpx
import pytest
from pydantic import TypeAdapter

from waldo.config.schema import Channel, GoogleChatChannel
from waldo.doctor import check_google_chat
from waldo.notify.channels import (
    GCHAT_MAX_BYTES,
    SendError,
    _chat_markup,
    gchat_text,
    not_configured,
    send_google_chat,
)
from waldo.notify.digest import Digest, payloads

URL = "https://chat.googleapis.com/v1/spaces/AAAA/messages?key=k&token=t"


def channel(url: str = URL, threads: bool = True) -> GoogleChatChannel:
    parsed = TypeAdapter(Channel).validate_python(
        {"id": "gchat", "type": "google_chat", "webhook_url": url, "threads": threads}
    )
    assert isinstance(parsed, GoogleChatChannel)
    return parsed


def test_markup_from_telegram_html() -> None:
    html = (
        "<b>🔴 CRITICAL | Acme Gateway</b>\n<i>CVE-2099-0001</i> in <code>acme-gw</code>\n"
        '<a href="https://example.com/a?x=1&amp;y=2">Advisory</a>\n'
        "<blockquote expandable>line one\nline two</blockquote>\n"
        "title with &lt;script&gt; and &lt;https://evil.example|click&gt;"
    )
    out = _chat_markup(html)
    assert out.startswith("*🔴 CRITICAL | Acme Gateway*\n_CVE-2099-0001_ in `acme-gw`")
    assert "<https://example.com/a?x=1&y=2|Advisory>" in out
    assert "> line one\n> line two" in out
    # feed text can never open a link or a mention of its own
    assert "<https://evil" not in out and "<script" not in out
    assert out.count("<") == 1


def test_markup_keeps_spaces_outside_marks() -> None:
    assert _chat_markup("<b>Fix: </b>upgrade") == "*Fix:* upgrade"
    assert _chat_markup("<b> </b>x") == " x"
    assert _chat_markup("Acme &gt;= 7.0, &lt; 7.2.4") == "Acme >= 7.0, < 7.2.4"


def test_text_adds_link_buttons_and_fits() -> None:
    payload = {
        "text": "<b>Title</b>",
        "reply_markup": {"inline_keyboard": [[{"text": "NVD", "url": "https://nvd.example.com/1"},
                                              {"text": "Done", "callback_data": "w1:d:7"}]]},
    }  # fmt: skip
    assert gchat_text(payload) == "*Title*\n\n<https://nvd.example.com/1|NVD>"
    long = gchat_text({"text": "ü" * 40_000})
    assert len(long.encode()) <= GCHAT_MAX_BYTES and long.endswith("…")


def test_send_and_reply_in_thread() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"name": "spaces/AAAA/messages/m1",
                                         "thread": {"name": "spaces/AAAA/threads/t1"}})  # fmt: skip

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert send_google_chat(client, channel(), {"text": "<b>hi</b>"}) == "spaces/AAAA/threads/t1"
    assert json.loads(seen[0].content) == {"text": "*hi*"}
    assert "messageReplyOption" not in str(seen[0].url)
    send_google_chat(client, channel(), {"text": "later"}, reply_to="spaces/AAAA/threads/t1")
    assert json.loads(seen[1].content)["thread"] == {"name": "spaces/AAAA/threads/t1"}
    assert seen[1].url.params["messageReplyOption"] == "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
    assert seen[1].url.params["token"] == "t"
    send_google_chat(client, channel(threads=False), {"text": "x"}, reply_to="spaces/AAAA/threads/t1")
    assert "thread" not in json.loads(seen[2].content)


def test_errors_carry_no_url() -> None:
    def limited(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "7"}, json={})

    with pytest.raises(SendError) as exc:
        send_google_chat(httpx.Client(transport=httpx.MockTransport(limited)), channel(), {"text": "x"})
    assert exc.value.retry_after == 7 and not exc.value.permanent

    def denied(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403, json={"error": {"code": 403, "message": "The caller does not have permission"}}
        )

    with pytest.raises(SendError) as exc:
        send_google_chat(httpx.Client(transport=httpx.MockTransport(denied)), channel(), {"text": "x"})
    assert exc.value.permanent and "permission" in str(exc.value)
    assert "token" not in str(exc.value) and "chat.googleapis" not in str(exc.value)


def test_configured_and_doctor() -> None:
    assert not_configured(channel()) is None
    assert not_configured(channel(url="")) == "webhook_url not set"
    assert check_google_chat(channel())[0].status == "ok"
    assert check_google_chat(channel(url="https://example.com/hook"))[0].status == "fail"
    assert (
        check_google_chat(channel(url="https://chat.googleapis.com/v1/spaces/A/messages"))[0].status == "fail"
    )


def test_digest_goes_in_parts() -> None:
    digest = Digest("gchat", [])
    out = payloads(digest, channel(), date(2026, 12, 19))
    assert out and all("text" in p for p in out)
