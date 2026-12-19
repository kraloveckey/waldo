"""The email channel (ADR-043)."""

from __future__ import annotations

from typing import Any, ClassVar

import pytest

from waldo.config.schema import EmailChannel
from waldo.notify.channels import SendError, email_parts, send_email

PAYLOAD = {
    "text": '🔴 <b>CRITICAL | Keycloak</b>\nAuth bypass\n\n<blockquote expandable>details</blockquote>',
    "reply_markup": {"inline_keyboard": [[{"text": "🔗 NVD", "url": "https://nvd.nist.gov/x"}],
                                         [{"text": "✅ Done", "callback_data": "w1:d:1"}]]},
}  # fmt: skip


def channel(**smtp: Any) -> EmailChannel:
    return EmailChannel.model_validate({
        "id": "mail", "type": "email", "from": "waldo@example.org", "to": ["sec@example.org"],
        "smtp": {"host": "smtp.example.org", "port": 587, "tls": "starttls", "user": "u", "password": "p",
                 **smtp},
    })  # fmt: skip


def test_mail_is_the_telegram_text_laid_out() -> None:
    subject, html, plain = email_parts(PAYLOAD)
    assert subject == "[Waldo] 🔴 CRITICAL | Keycloak"
    assert ">details</div>" in html and 'href="https://nvd.nist.gov/x"' in html and ">🔗 NVD</a>" in html
    assert ">CRITICAL</span>Keycloak" in html and "border-top:4px solid #dc2626" in html  # level badge
    assert "Done" not in html  # buttons that need Telegram are left out
    assert plain.endswith("🔗 NVD: https://nvd.nist.gov/x") and "<b>" not in plain


class FakeSMTP:
    sent: ClassVar[list[Any]] = []
    fail: Exception | None = None

    def __init__(self, host: str, port: int, timeout: int = 0, **_: Any) -> None:
        self.calls = [("connect", host, port)]

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def starttls(self, context: Any = None) -> None:
        self.calls.append(("starttls",))

    def login(self, user: str, password: str) -> None:
        if FakeSMTP.fail:
            raise FakeSMTP.fail

    def send_message(self, msg: Any) -> None:
        FakeSMTP.sent.append((self.calls, msg))


def test_send_and_errors_without_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail = [], None
    message_id = send_email(channel(), PAYLOAD)
    calls, msg = FakeSMTP.sent[0]
    assert calls == [("connect", "smtp.example.org", 587), ("starttls",)]
    assert msg["To"] == "sec@example.org" and msg["Message-ID"] == message_id
    assert msg.get_body(("html",)) is not None and msg.get_body(("plain",)) is not None
    FakeSMTP.fail = smtplib.SMTPAuthenticationError(535, b"bad password p")
    with pytest.raises(SendError, match=r"^email: login rejected") as err:
        send_email(channel(), PAYLOAD)
    assert "password p" not in str(err.value) and err.value.permanent


def test_logo_is_attached_inline(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail = [], None
    send_email(channel(), PAYLOAD)
    msg = FakeSMTP.sent[0][1]
    html = msg.get_body(("related", "html"))
    assert html is not None
    images = [p for p in msg.walk() if p.get_content_type() == "image/png"]
    assert len(images) == 1 and images[0].get_payload(decode=True).startswith(b"\x89PNG")
    cid = images[0]["Content-ID"].strip("<>")
    assert f'src="cid:{cid}"' in msg.get_body(("html",)).get_content()
    FakeSMTP.sent = []
    send_email(channel().model_copy(update={"logo": False}), PAYLOAD)
    assert not [p for p in FakeSMTP.sent[0][1].walk() if p.get_content_type() == "image/png"]


def test_mail_layout_by_shape() -> None:
    from waldo.notify.email_html import render

    doc = render("<b>📋 Digest | Fri 18 Dec</b>\n3 findings\n\n<b>🆕 New CVEs (3)</b>\n"
                 "🟠 <b>PHP</b>: <a href=\"https://x\">CVE-1</a> text\n• a bullet\n"
                 "📊 <b>CVSS:</b> 9.8", [], None)  # fmt: skip
    assert "<b>Digest | Fri 18 Dec</b></div>" in doc and "📋" not in doc  # the icon leaves the title
    assert "border-top:4px solid #7c6fe0" in doc and "3 findings</div>" in doc
    assert "<b>New CVEs (3)</b>" in doc and ">CVSS</span>&nbsp; 9.8" in doc
    assert "• a bullet" in doc and "Sent by Waldo" in doc and "cid:" not in doc


def test_attachment(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent, FakeSMTP.fail = [], None
    send_email(
        channel(), {"text": "📊 <b>Security status</b>"}, [("dashboard.html", b"<html></html>", "text/html")]
    )
    files = [p for p in FakeSMTP.sent[0][1].walk() if p.get_filename() == "dashboard.html"]
    assert len(files) == 1 and files[0].get_content_type() == "text/html"
    assert files[0].get_payload(decode=True) == b"<html></html>"
