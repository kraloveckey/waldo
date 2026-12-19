"""Internet exposure from Certificate Transparency and InternetDB (ADR-044)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from conftest import replace_in
from test_notify import ENV, FakeApis
from waldo import exposure
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import ExposureRules
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 11, 10, tzinfo=UTC)
CRT = [{"name_value": "vpn.example.com\n*.example.com"}, {"name_value": "git.example.com"},
       {"name_value": "old.example.com"}, {"name_value": "evil.com"}]  # fmt: skip


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "x.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "escalation:\n",
               "exposure:\n  domains: [example.com]\n  exclude: ['^old[.]']\n"
               "  channels: [tg-security:critical]\n\n"
               "escalation:\n")  # fmt: skip
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def test_names_are_filtered() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.certspotter.com":  # the second log adds what crt.sh missed
            after = request.url.params.get("after")
            return httpx.Response(200, json=[] if after else [{"id": "9", "dns_names": ["new.example.com"]}])
        assert request.url.params["q"] == "%.example.com" and request.url.params["exclude"] == "expired"
        return httpx.Response(200, json=CRT)

    rules = ExposureRules(domains=["example.com"], exclude=[r"^old\."])
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        names, notes = exposure.discover(client, rules, lambda _: None)
    # no wildcard, no other domain, nothing excluded
    assert names == {"vpn.example.com", "git.example.com", "new.example.com"}
    assert notes == ["example.com: 6 names (5 from crt.sh, 1 from CertSpotter)"]


def test_private_addresses_are_not_public() -> None:
    assert exposure.public("8.8.8.8") and not exposure.public("10.0.0.5") and not exposure.public("127.0.0.1")


def test_run_maps_items_and_alerts_on_change(conn: sqlite3.Connection, bundle: ConfigBundle,
                                             monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    ips = {"vpn.example.com": ["93.184.216.34"], "git.example.com": ["10.1.2.3"]}
    monkeypatch.setattr(exposure, "resolve", lambda name: ips.get(name, []))
    cpes = ["cpe:/a:openbsd:openssh:8.9", "cpe:/o:linux:linux_kernel"]
    shodan: dict[str, Any] = {"ports": [443], "cpes": cpes, "vulns": [], "tags": []}
    apis = FakeApis()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "crt.sh":
            return httpx.Response(200, json=CRT)
        if request.url.host == "api.certspotter.com":
            return httpx.Response(200, json=[])
        if request.url.host == "internetdb.shodan.io":
            return httpx.Response(200, json=shodan | {"ip": request.url.path.strip("/")})
        return apis(request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = exposure.run_exposure(conn, client, bundle, NOW, sleep=lambda _: None)
        assert first is not None and (first.names, first.ips, first.alerts) == (2, 1, [])  # history
        assert (
            exposure.run_exposure(conn, client, bundle, NOW + timedelta(hours=1), sleep=lambda _: None)
            is None
        )
        shodan.update(ports=[22, 443], vulns=["CVE-2026-1"])
        later = exposure.run_exposure(conn, client, bundle, NOW + timedelta(days=1), sleep=lambda _: None)
    assert later is not None and len(later.alerts) == 2
    texts = [b["text"] for b in apis.to("api.telegram.org")]
    assert texts[0].startswith("🌍 <b>New open port on vpn.example.com</b>\n93.184.216.34: 22")
    assert "CVE-2026-1" in texts[1]
    places = dict(conn.execute("SELECT watch_id, places FROM exposure_items").fetchall())
    assert json.loads(places["openssh-openssl"]) == ["vpn.example.com"]  # OpenSSH seen on a public IP
    assert "linux-kernel" not in places  # an OS CPE is no exposed service


def test_crtsh_retries_then_certspotter() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        if request.url.host == "crt.sh":
            return httpx.Response(502)
        if request.url.params.get("after"):
            return httpx.Response(200, json=[])
        return httpx.Response(200, json=[{"id": "1", "dns_names": ["a.example.org", "*.example.org"]}])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        names, notes = exposure.discover(client, ExposureRules(domains=["example.org"]), lambda _: None)
    assert calls.count("crt.sh") == 3 and names == {"a.example.org"}
    assert notes == ["example.org: 2 names (crt.sh HTTP 502 after 3 tries, 2 from CertSpotter)"]
