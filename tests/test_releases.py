"""Release watch and end-of-life warnings (ADR-045)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from test_notify import ENV, FakeApis
from waldo import releases
from waldo.config.loader import ConfigBundle, load_config
from waldo.store import connect, migrate
from waldo.versions import key

NOW = datetime(2026, 12, 11, 12, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "r.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def test_kinds() -> None:
    assert releases.kind_of(key("27.0.0"), key("26.4.1")) == "major"  # type: ignore[arg-type]
    assert releases.kind_of(key("26.5.0"), key("26.4.1")) == "minor"  # type: ignore[arg-type]
    assert releases.kind_of(key("26.4.2"), key("26.4.1")) == "patch"  # type: ignore[arg-type]
    assert releases.clean("v26.4.2") == "26.4.2" and releases.clean("release-1.27.3") == "1.27.3"
    assert releases.clean("n8n@1.80.0") == "1.80.0" and releases.clean("wazuh-v4.14.1") == "4.14.1"
    assert not releases.SECURITY_RE.search("Security Onion 2.4.100: new Security dashboard")
    assert releases.SECURITY_RE.search(
        "This release contains security fixes"
    ) and releases.SECURITY_RE.search("Fixes GHSA-abcd-efgh-ijkl")


def gh(tags: list[tuple[str, str]]) -> list[dict[str, Any]]:
    return [
        {
            "tag_name": t,
            "html_url": f"https://github.com/x/y/releases/tag/{t}",
            "published_at": "2026-12-11T00:00:00Z",
            "body": body,
            "prerelease": "rc" in t,
            "draft": False,
        }
        for t, body in tags
    ]


def test_first_look_is_history_then_new_versions(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    item = next(i for i in bundle.watchlist.items if i.releases and i.releases.github)
    pages = [
        gh([("v1.0.0", ""), ("v1.1.0", "")]),
        gh(
            [
                ("v1.0.0", ""),
                ("v1.1.0", ""),
                ("v1.2.0-rc1", ""),
                ("v1.1.1", "Fixes CVE-2026-1234, a security issue"),
            ]
        ),
    ]
    conn.execute(
        "INSERT INTO threats (key, title, first_seen, last_changed, fingerprint) VALUES"
        " ('CVE-2026-1234', 't', 'x', 'x', 'f')"
    )
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES ('CVE-2026-1234', 'CVE-2026-1234')")
    conn.execute(
        "INSERT INTO findings (threat_key, watch_id, domain, level, state, created_at, updated_at, origin)"
        " VALUES ('CVE-2026-1234', ?, 'security', 4, 'notified', 'x', 'x', 'live')",
        (item.id,),
    )
    etags: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        etags.append(request.headers.get("if-none-match"))
        return httpx.Response(200, json=pages.pop(0), headers={"etag": f'W/"{len(pages)}"'})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert releases.check_item(conn, client, bundle, item, NOW, None) == []  # history
        out = releases.check_item(conn, client, bundle, item, NOW, None)
    assert etags == [None, 'W/"1"']
    assert len(out) == 1  # the RC is skipped
    text, channels = out[0]
    assert "🛡" in text and "1.1.1" in text and "CVE-2026-1234 (#1)" in text
    assert channels  # fixes an open finding: HIGH, an instant route
    row = conn.execute("SELECT kind, security, sent FROM releases WHERE version = '1.1.1'").fetchone()
    assert tuple(row) == ("patch", 1, 1)


def test_not_modified_costs_nothing(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    item = next(i for i in bundle.watchlist.items if i.releases and i.releases.github)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(304))) as client:
        assert releases.check_item(conn, client, bundle, item, NOW, None) == []


def test_eol_warns_once_per_threshold(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = next(i for i in bundle.watchlist.items if i.eol)
    item = item.model_copy(update={"eol_cycles": ["24"]})
    lines = [
        {"name": "24", "eolFrom": "2027-01-05", "latest": {"name": "26.4.1"}},
        {"name": "26", "eolFrom": "2028-01-01"},
    ]
    monkeypatch.setattr(releases, "eol_lines", lambda client, slug, down=None: lines)
    with httpx.Client(transport=httpx.MockTransport(FakeApis())) as client:
        first = releases.check_eol(
            conn, client, bundle, item, date(2026, 12, 11)
        )  # 25 days left: the 30 mark
        again = releases.check_eol(conn, client, bundle, item, date(2026, 12, 12))
    assert len(first) == 1 and again == []
    assert "reaches end of support in 25 days" in first[0][0] and "Move to:</b> 26" in first[0][0]


def test_eol_one_message_per_product_without_distro_builds(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = next(i for i in bundle.watchlist.items if i.id == "nginx").model_copy(update={"eol": "nginx"})
    conn.executemany("INSERT INTO fleet_item_versions (watch_id, package, version, hosts)"
                     " VALUES ('nginx', ?, ?, ?)",
                     [("nginx", "1.18.0-6ubuntu14.24", 14), ("nginx-common", "1.18.0-6ubuntu14.24", 14),
                      ("nginx", "1.30.7-1~noble", 14), ("nginx", "1.28.0-1~noble", 2),
                      ("nginx-common", "1.28.0-1~noble", 2), ("nginx", "1.24.0-2ubuntu7.5", 9)])  # fmt: skip
    lines = [
        {"name": "1.30", "eolFrom": None, "latest": {"name": "1.30.7"}},
        {"name": "1.28", "eolFrom": "2026-04-14", "latest": {"name": "1.28.3"}},
        {"name": "1.24", "eolFrom": "2024-04-23"},
        {"name": "1.21", "eolFrom": "2022-06-21"},
        {"name": "1.18", "eolFrom": "2021-04-20"},
    ]
    monkeypatch.setattr(releases, "eol_lines", lambda client, slug, down=None: lines)
    with httpx.Client(transport=httpx.MockTransport(FakeApis())) as client:
        out = releases.check_eol(conn, client, bundle, item, date(2026, 12, 11))
    assert len(out) == 1
    text = out[0][0]
    assert text.startswith("⏳ <b>nginx 1.28 has reached its end of support</b>")
    assert "• <b>1.28</b> – ended 14 Apr 2026 – 1.28.0 on 2 hosts" in text  # once, not per package
    assert "1.21" not in text and "Move to:</b> 1.30 (latest 1.30.7)" in text
    assert "Distribution packages (1.18, 1.24) are left out" in text


def test_distro_builds() -> None:
    for v in (
        "1.18.0-6ubuntu14.24",
        "14.25-0ubuntu0.22.04.2",
        "18.19.1+dfsg-6ubuntu5",
        "5:7.0.15-1ubuntu0.24.04.6",
        "1.22.1-9+deb12u2",
        "2.4.37-65.el8",
    ):
        assert releases.distro_build(v), v
    for v in ("1.30.7-1~noble", "20.20.2-1nodesource1", "6:8.10.3-1rl1~noble1", "26.0.5", "3.5.3"):
        assert not releases.distro_build(v), v


def test_patch_after_a_short_version() -> None:
    assert releases.kind_of(key("1.0.1"), key("1.0")) == "patch"  # type: ignore[arg-type]
    assert releases.kind_of(key("1.1"), key("1.0.3")) == "minor"  # type: ignore[arg-type]


def test_eol_down_does_not_stop_releases(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        if request.url.host == "endoflife.date":
            raise httpx.ConnectError("Connection refused")
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        releases.run_releases(conn, client, bundle, NOW, force=True, sleep=lambda _: None)
    assert calls.count("endoflife.date") == 1  # tried once, then skipped for this run
    assert calls.count("api.github.com") >= 2  # releases still checked


def test_eol_from_github_when_the_api_is_blocked() -> None:
    page = """---
title: nginx
releases:
-   releaseCycle: "1.28"
    eol: false
    latest: "1.28.1"
-   releaseCycle: "1.18"
    eol: 2021-04-20
    latest: "1.18.0"
-   releaseCycle: "1.0"
    eol: true
---
# nginx
"""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "endoflife.date":
            raise httpx.ConnectError("Connection refused")  # the DNS filter answered 127.0.0.1
        assert request.url.path == "/endoflife-date/endoflife.date/master/products/nginx.md"
        return httpx.Response(200, text=page)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        lines = releases.eol_lines(client, "nginx")
    assert lines[1] == {"name": "1.18", "eolFrom": "2021-04-20", "isEol": False, "latest": {"name": "1.18.0"}}
    assert lines[0]["eolFrom"] is None and lines[2]["isEol"] is True


def test_first_eol_run_is_one_summary(conn: sqlite3.Connection, bundle: ConfigBundle,
                                      monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    ended = [{"name": "1.18", "eolFrom": "2021-04-20"}]
    monkeypatch.setattr(releases, "eol_lines", lambda client, slug, down=None: ended)
    monkeypatch.setattr(releases, "check_item", lambda *a: [])
    items = [i.model_copy(update={"eol_cycles": ["1.18"]}) if i.eol else i for i in bundle.watchlist.items]
    import dataclasses

    config = dataclasses.replace(bundle, watchlist=bundle.watchlist.model_copy(update={"items": items}))
    apis = FakeApis()
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        releases.run_releases(conn, client, config, NOW, force=True, sleep=lambda _: None)
    texts = [b["text"] for b in apis.to("api.telegram.org")]
    assert len(texts) == 1 and texts[0].startswith("⏳ <b>End of life:") and texts[0].count("• ") >= 2


# ---------------------------------------------------------------- ADR-067


def test_silent_notes_but_an_advisory_names_the_fix(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keycloak 26.8.3: the GitHub notes list no CVE, the advisories say 'fixed in 26.8.3'."""
    from types import SimpleNamespace

    import waldo.notify.message

    item = next(i for i in bundle.watchlist.items if i.releases and i.releases.github)
    pages = [gh([("v1.0.0", "")]), gh([("v1.0.0", ""), ("v1.0.1", "Bug fixes and improvements")])]
    conn.execute(
        "INSERT INTO threats (key, title, first_seen, last_changed, fingerprint) VALUES"
        " ('CVE-2026-5555', 't', 'x', 'x', 'f')"
    )
    conn.execute(
        "INSERT INTO findings (id, threat_key, watch_id, domain, level, state, created_at, updated_at,"
        " origin) VALUES (7, 'CVE-2026-5555', ?, 'security', 3, 'notified', 'x', 'x', 'live')",
        (item.id,),
    )
    monkeypatch.setattr(waldo.notify.message, "build_message",
                        lambda conn, fid, config: SimpleNamespace(fixed_in=["1.0.1"]))  # fmt: skip
    with httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=pages.pop(0)))
    ) as client:
        assert releases.check_item(conn, client, bundle, item, NOW, None) == []  # history
        out = releases.check_item(conn, client, bundle, item, NOW, None)
    assert out, "a release that fixes an open finding is sent"
    text = out[0][0]
    assert "🛡" in text and "CVE-2026-5555 (#7)" in text
    row = conn.execute("SELECT security, level FROM releases WHERE version = '1.0.1'").fetchone()
    assert tuple(row) == (1, "HIGH")


def test_routes_by_release_type(bundle: ConfigBundle) -> None:
    import dataclasses

    from waldo.config.schema import Route
    from waldo.core.models import Level

    routes = [
        Route.model_validate({"levels": ["HIGH", "MEDIUM", "LOW"], "domain": "release", "mode": "instant",
                              "types": ["security"], "channels": ["tg-security:critical"]}),
        Route.model_validate({"levels": ["HIGH", "MEDIUM", "LOW"], "domain": "release", "mode": "instant",
                              "types": ["major", "minor", "patch", "eol"],
                              "channels": ["tg-security:releases"]}),
    ]  # fmt: skip
    config = dataclasses.replace(bundle, rules=bundle.rules.model_copy(update={"routes": routes}))
    assert releases.routes(config, Level.MEDIUM, "security") == (["tg-security:critical"], False)
    assert releases.routes(config, Level.LOW, "patch") == (["tg-security:releases"], False)
    assert releases.routes(config, Level.HIGH, "eol") == (["tg-security:releases"], False)
    with pytest.raises(ValueError, match="types is for domain: release"):
        Route.model_validate({"levels": ["HIGH"], "domain": "security", "mode": "instant",
                              "types": ["security"], "channels": ["x"]})  # fmt: skip


def test_low_releases_are_silent_in_telegram(bundle: ConfigBundle) -> None:
    from waldo.core.models import Level
    from waldo.reports import _send

    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        _send(
            client, bundle, "tg-security:releases", releases.Outgoing("🩹 patch", Level.LOW), level=Level.LOW
        )
        _send(client, bundle, "tg-security:releases", "🛡 security", level=Level.HIGH)
    assert sent[0].get("disable_notification") is True and "disable_notification" not in sent[1]


def test_doctor_shows_release_checks(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    from waldo.doctor import check_releases

    items = [i for i in bundle.watchlist.items if i.active and i.releases]
    assert check_releases(conn, bundle, NOW)[-1].text.startswith("never checked yet")
    for i in items:
        conn.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (f"release.last:{i.id}", NOW.isoformat()))
    ok = check_releases(conn, bundle, NOW)
    assert [c.status for c in ok] == ["ok"] and f"{len(items)} products" in ok[0].text
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        (f"release.error:{items[0].id}", f"{NOW.isoformat()} HTTPStatusError: 403 rate limit"),
    )
    conn.execute(
        "UPDATE meta SET value = '2026-11-01T00:00:00+00:00' WHERE key = ?", (f"release.last:{items[1].id}",)
    )
    checks = check_releases(conn, bundle, NOW)
    assert [c.status for c in checks] == ["warn", "fail"] and "rate limit" in checks[0].text
