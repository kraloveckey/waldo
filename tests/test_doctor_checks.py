"""`waldo doctor`, check by check: what it says when a service is fine, refuses, or answers nonsense."""

from __future__ import annotations

import dataclasses
import os
import smtplib
import sqlite3
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from test_notify import ENV
from waldo import doctor
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import DiscordChannel, EmailChannel, LeaksGitlab, LeaksRules, TelegramChannel
from waldo.store import connect, migrate


def client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def statuses(checks: list[doctor.Check]) -> list[str]:
    return [c.status for c in checks]


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "d.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None
    return result.bundle


def test_github_token() -> None:
    assert statuses(doctor.check_github(client(lambda r: httpx.Response(200)), None)) == ["warn"]
    assert statuses(doctor.check_github(client(lambda r: httpx.Response(401)), "t")) == ["fail"]
    assert statuses(doctor.check_github(client(lambda r: httpx.Response(502, text="<html>")), "t")) == [
        "warn"
    ]
    soon = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(time.time() + 2 * 86400))
    ok = client(lambda r: httpx.Response(
        200, json={"resources": {"core": {"remaining": 10, "limit": 5000}}},
        headers={"github-authentication-token-expiration": soon},
    ))  # fmt: skip
    checks = doctor.check_github(ok, "t")
    assert statuses(checks) == ["ok", "fail"] and "10/5000" in checks[0].text

    def down(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    assert statuses(doctor.check_github(client(down), "t")) == ["warn"]


def test_nvd_key() -> None:
    assert statuses(doctor.check_nvd(client(lambda r: httpx.Response(200)), None)) == ["warn"]
    assert statuses(doctor.check_nvd(client(lambda r: httpx.Response(200, json={})), "k")) == ["ok"]
    refused = doctor.check_nvd(
        client(lambda r: httpx.Response(403, headers={"message": "Invalid apiKey"})), "k"
    )
    assert statuses(refused) == ["fail"] and "Invalid apiKey" in refused[0].text


def _telegram(bundle: ConfigBundle) -> TelegramChannel:
    return next(c for c in bundle.channels.channels if isinstance(c, TelegramChannel))


def test_telegram_bot(bundle: ConfigBundle) -> None:
    channel = _telegram(bundle).model_copy(update={"topics": {"critical": "11", "broken": "abc"}})

    def answers(webhook: str, pending: int) -> Callable[[httpx.Request], httpx.Response]:
        def handler(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1]
            result: dict[str, Any] = {
                "getMe": {"username": "example_bot"},
                "getWebhookInfo": {"url": webhook, "pending_update_count": pending},
                "getChat": {"title": "Waldo"},
            }[method]
            return httpx.Response(200, json={"ok": True, "result": result})

        return handler

    good = doctor.check_telegram(client(answers("", 0)), channel.model_copy(update={"topics": {"c": "11"}}))
    assert statuses(good) == ["ok"] and "@example_bot in Waldo" in good[0].text
    bad = doctor.check_telegram(client(answers("https://hook.example", 500)), channel)
    assert statuses(bad) == ["ok", "fail", "warn", "fail"]
    refused = doctor.check_telegram(
        client(lambda r: httpx.Response(401, json={"ok": False, "description": "Unauthorized"})), channel
    )
    assert statuses(refused) == ["fail"] and "123" not in refused[0].text


def test_discord_webhook(bundle: ConfigBundle) -> None:
    channel = next(c for c in bundle.channels.channels if isinstance(c, DiscordChannel))
    assert statuses(
        doctor.check_discord(client(lambda r: httpx.Response(200, json={"name": "w"})), channel)
    ) == ["ok"]
    assert statuses(doctor.check_discord(client(lambda r: httpx.Response(404)), channel)) == ["fail"]
    assert statuses(doctor.check_discord(client(lambda r: httpx.Response(503)), channel)) == ["warn"]


class SMTP:
    login_error: Exception | None = None
    connect_error: Exception | None = None

    def __init__(self, *_: Any, **__: Any) -> None:
        if SMTP.connect_error:
            raise SMTP.connect_error

    def __enter__(self) -> SMTP:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def starttls(self, **_: Any) -> None:
        pass

    def login(self, *_: Any) -> None:
        if SMTP.login_error:
            raise SMTP.login_error


def test_email_login(bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(smtplib, "SMTP", SMTP)
    channel = EmailChannel.model_validate({
        "id": "mail", "type": "email", "from": "w@example.org", "to": ["s@example.org"],
        "smtp": {"host": "smtp.example.org", "port": 587, "tls": "starttls", "user": "u", "password": "p"},
    })  # fmt: skip
    SMTP.login_error = SMTP.connect_error = None
    assert statuses(doctor.check_email(channel)) == ["ok"]
    SMTP.login_error = smtplib.SMTPAuthenticationError(535, b"no")
    assert doctor.check_email(channel)[0].text == "login rejected"
    SMTP.login_error, SMTP.connect_error = None, OSError("refused")
    assert "OSError" in doctor.check_email(channel)[0].text


def test_storage_and_env_file(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    assert "no backups yet" in doctor.check_storage(data, None)[-1].text
    backups = data / "backups"
    backups.mkdir()
    old = backups / "waldo-20261101.db.gz"
    old.write_bytes(b"x")
    os.utime(old, (time.time() - 5 * 86400, time.time() - 5 * 86400))
    assert any(c.status == "warn" and "1 backups" in c.text for c in doctor.check_storage(data, tmp_path))
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    env.chmod(0o644)
    assert statuses(doctor.check_env_file(env)) == ["fail"]
    env.chmod(0o600)
    assert statuses(doctor.check_env_file(env)) == ["ok"]
    assert statuses(doctor.check_env_file(None)) == ["warn"]


def test_probes(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO item_probes VALUES ('keycloak', '26.0.1', '2026-12-16', NULL)")
    conn.execute("INSERT INTO item_probes VALUES ('kuma', '1.23', '2026-12-16', 'HTTP 502')")
    checks = doctor.check_probes(conn)
    assert statuses(checks) == ["ok", "warn"] and "last known 1.23" in checks[1].text


def test_leaks_settings(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    def with_leaks(rules: LeaksRules) -> ConfigBundle:
        return dataclasses.replace(bundle, rules=bundle.rules.model_copy(update={"leaks": rules}))

    assert doctor.check_leaks(conn, bundle) == [] or bundle.rules.leaks is not None
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr("waldo.leaks.github_token", lambda config: None)
    monkeypatch.setattr("waldo.leaks.gitleaks_path", lambda: None)
    gitlab = LeaksGitlab.model_validate(
        {"url": "https://gitlab.example.org", "token_env": "WALDO_TEST_GITLAB"}
    )
    checks = doctor.check_leaks(conn, with_leaks(LeaksRules(keywords=["example.org"], gitlab=gitlab)))
    texts = " ".join(c.text for c in checks)
    assert "needs GITHUB_TOKEN" in texts and "needs gitleaks" in texts and "WALDO_TEST_GITLAB" in texts
    monkeypatch.setattr("waldo.leaks.github_token", lambda config: "t")
    quiet = doctor.check_leaks(
        conn, with_leaks(LeaksRules(keywords=["example.org"], channels=["discord-critical"]))
    )
    assert statuses(quiet) == ["ok"] and "0 open" in quiet[0].text


def test_service_state_parsing_and_drift_check() -> None:
    assert doctor.check_service_file(None) == []
    assert statuses(doctor.check_service_file(["config folder: x"])) == ["fail", "fail"]


def test_ages_under_an_hour_show_minutes() -> None:
    from datetime import timedelta

    from waldo.doctor import _days

    assert [_days(timedelta(minutes=m)) for m in (20, 90, 60 * 30)] == ["20 min", "1 h", "1 days"]


def test_in_the_container_compose_runs_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    """The image sets WALDO_CONTAINER: no launchd or systemd to look for there (ADR-082)."""
    from waldo import service
    from waldo.doctor import check_service

    monkeypatch.setenv("WALDO_CONTAINER", "1")
    assert check_service(run=lambda _cmd: (1, "")) == [
        doctor.Check("service", "ok", "runs in a container: docker compose keeps it up")
    ]
    with pytest.raises(RuntimeError, match="container"):
        service.kind_for_platform("Linux")
