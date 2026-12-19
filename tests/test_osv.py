"""OSV: fixed versions for fleet detections (ADR-070)."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from waldo.config.schema import FleetRules, Source
from waldo.fleet import fleet_cves, osv_asks, store_fixes, store_fleet
from waldo.sources import build_source
from waldo.sources.base import FleetSnapshot, FleetVuln, SourceParseError, SourceState
from waldo.sources.http import FetchError
from waldo.sources.osv import (
    OsvAsk,
    OsvSource,
    distro_fix,
    ecosystem_for,
    language_fix,
    pick_fixed,
    source_names,
)
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
JAMMY = "Ubuntu 22.04.5 LTS (Jammy Jellyfish)"
NOBLE = "Ubuntu:24.04:LTS"


def affected(eco: str, name: str, *fixed: str) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}, *({"fixed": f} for f in fixed)]
    return {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}


UBUNTU_RECORD = {
    "id": "UBUNTU-CVE-2026-1000",
    "affected": [
        affected(NOBLE, "linux", "6.8.0-60.63"),
        affected(NOBLE, "linux-aws", "6.8.0-1030.32"),
        affected("Ubuntu:22.04:LTS", "linux-aws-6.8", "6.8.0-1030.32~22.04.1"),
        affected("Ubuntu:22.04:LTS", "linux-aws", "5.15.0-1080.87"),
        affected("Ubuntu:22.04:LTS", "linux-hwe-6.8", "6.8.0-60.63~22.04.1"),
        affected(NOBLE, "openssl"),  # no fix yet
        affected("Ubuntu:Pro:20.04:LTS", "sudo", "1.8.31-1ubuntu1.5+esm1"),
    ],
}


def test_ecosystems() -> None:
    assert ecosystem_for("deb", JAMMY) == "Ubuntu:22.04:LTS"
    assert ecosystem_for("deb", "Ubuntu 25.10") == "Ubuntu:25.10"
    assert ecosystem_for("deb", "Debian GNU/Linux 12 (bookworm)") == "Debian:12"
    assert ecosystem_for("pypi", None) == "PyPI" and ecosystem_for("npm", JAMMY) == "npm"
    assert ecosystem_for("rpm", "Rocky Linux 9") is None and ecosystem_for("deb", None) is None


def test_kernel_binaries_map_to_source_packages() -> None:
    assert source_names("linux-image-6.8.0-1021-aws", "6.8.0-1021.23", NOBLE) == (
        ["linux-aws-6.8", "linux-aws", "linux"], "6.8",
    )  # fmt: skip
    assert source_names("linux-image-6.8.0-45-generic", "6.8.0-45.45~22.04.1", "Ubuntu:22.04:LTS")[0][0] == (
        "linux-hwe-6.8"
    )
    assert source_names("linux-aws", "6.8.0.1021.23", NOBLE)[0][:2] == ["linux-aws-6.8", "linux-aws"]
    assert source_names("linux-image-6.1.0-28-amd64", "6.1.119-1", "Debian:12") == (["linux"], "6.1")
    assert source_names("openssl", "3.0.13-0ubuntu3.4", NOBLE) == (["openssl"], None)


def test_distribution_record() -> None:
    def fix(package: str, version: str, eco: str = NOBLE) -> tuple[str, str | None]:
        got = distro_fix(UBUNTU_RECORD, OsvAsk("CVE-2026-1000", package, version, eco))
        return got.state, got.fixed

    assert fix("linux-image-6.8.0-1021-aws", "6.8.0-1021.23") == ("fixed", "6.8.0-1030.32")
    # jammy runs the 6.8 aws kernel: the 6.8 backport, not jammy's 5.15 linux-aws
    assert fix("linux-image-6.8.0-1021-aws", "6.8.0-1021.23~22.04.1", "Ubuntu:22.04:LTS") == (
        "fixed", "6.8.0-1030.32~22.04.1",
    )  # fmt: skip
    assert fix("linux-image-6.8.0-45-generic", "6.8.0-45.45~22.04.1", "Ubuntu:22.04:LTS") == (
        "fixed", "6.8.0-60.63~22.04.1",
    )  # fmt: skip
    assert fix("openssl", "3.0.13-0ubuntu3.4") == ("unfixed", None)
    assert fix("sudo", "1.8.31-1ubuntu1.5", "Ubuntu:20.04:LTS") == ("fixed", "1.8.31-1ubuntu1.5+esm1")  # Pro
    assert fix("curl", "8.5.0-2ubuntu10") == ("unknown", None)
    assert distro_fix(None, OsvAsk("CVE-2026-1000", "curl", "1", NOBLE)).state == "unknown"


def test_language_advisories() -> None:
    vulns = [
        {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-2000"],
         "affected": [affected("PyPI", "Django", "4.2.17"), affected("PyPI", "django", "5.1.4")]},
        {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-2001"], "affected": [affected("PyPI", "django")]},
    ]  # fmt: skip
    assert language_fix(vulns, OsvAsk("CVE-2026-2000", "django", "5.1.2", "PyPI")).fixed == "5.1.4"
    assert language_fix(vulns, OsvAsk("CVE-2026-2000", "django", "4.2.10", "PyPI")).fixed == "4.2.17"
    assert language_fix(vulns, OsvAsk("CVE-2026-2001", "django", "5.1.2", "PyPI")).state == "unfixed"
    assert language_fix(vulns, OsvAsk("CVE-2026-9999", "django", "5.1.2", "PyPI")).state == "unknown"
    assert pick_fixed("1.0", ["1.0rc1", "0.9"]) is None and pick_fixed("1.0rc1", ["1.0"]) == "1.0"


def source() -> Source:
    return Source.model_validate({"id": "osv", "type": "osv", "tier": "A", "kind": "vuln", "role": "enrich",
                                  "urls": ["https://api.osv.example.org/v1"]})  # fmt: skip


def test_fetch_asks_records_and_queries() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.url.path.endswith("/vulns/UBUNTU-CVE-2026-1000"):
            return httpx.Response(200, json=UBUNTU_RECORD)
        if request.url.path.endswith("/query"):
            body = json.loads(request.content)
            if "page_token" not in body:
                return httpx.Response(200, json={"vulns": [], "next_page_token": "p2"})
            return httpx.Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "GHSA-x",
                            "aliases": ["CVE-2026-2000"],
                            "affected": [affected("npm", "lodash", "4.17.21")],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    plugin = build_source(source())
    assert isinstance(plugin, OsvSource)
    plugin.pause = 0
    plugin.asks = [
        OsvAsk("CVE-2026-1000", "linux-image-6.8.0-1021-aws", "6.8.0-1021.23", NOBLE),
        OsvAsk("CVE-2026-1000", "openssl", "3.0.13", NOBLE),
        OsvAsk("CVE-2026-2000", "lodash", "4.17.15", "npm"),
        OsvAsk("CVE-2026-3000", "curl", "8.5.0", "Debian:12"),
    ]
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = plugin.fetch(client, SourceState())
    assert seen.count("GET /v1/vulns/UBUNTU-CVE-2026-1000") == 1  # one record for both packages
    assert [(f.package, f.state, f.fixed) for f in result.fixes or []] == [
        ("linux-image-6.8.0-1021-aws", "fixed", "6.8.0-1030.32"),
        ("openssl", "unfixed", None),
        ("curl", "unknown", None),  # DEBIAN-CVE-2026-3000: 404
        ("lodash", "fixed", "4.17.21"),  # found on the second page
    ]
    assert "2 fixed, 1 no fix yet" in result.notes[0]
    with (
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as client,
        pytest.raises(FetchError),
    ):
        plugin.fetch(client, SourceState())
    with (
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>"))) as client,
        pytest.raises(SourceParseError),
    ):
        plugin.fetch(client, SourceState())


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "o.db")
    migrate(c)
    yield c
    c.close()


def vuln(agent: str, cve: str, package: str, version: str, fixed: str | None = None,
         kind: str = "deb") -> FleetVuln:  # fmt: skip
    return FleetVuln(agent, f"host-{agent}", JAMMY, cve, package, version, kind, "High", 7.5, fixed, None)


def test_fleet_shows_osv_fixes(conn: sqlite3.Connection) -> None:
    vulns = [
        vuln("1", "CVE-2026-1000", "linux-image-6.8.0-1021-aws", "6.8.0-1021.23~22.04.1"),
        vuln("2", "CVE-2026-1000", "linux-image-6.8.0-1021-aws", "6.8.0-1021.23~22.04.1"),
        vuln("1", "CVE-2026-2000", "openssl", "3.0.2", fixed="3.0.2-fix"),  # Wazuh knows: not asked
        vuln("1", "CVE-2026-3000", "requests", "2.30.0", kind="pypi"),
        vuln("1", "CVE-2026-4000", "zlib", "1.2", kind="rpm"),  # OSV cannot say: not asked
    ]
    store_fleet(conn, FleetSnapshot(vulns, [], agents=2, cves=4, detections=5))
    asks = osv_asks(conn, NOW)
    assert [(a.cve, a.ecosystem) for a in asks] == [
        ("CVE-2026-1000", "Ubuntu:22.04:LTS"), ("CVE-2026-3000", "PyPI"),
    ]  # fmt: skip
    from waldo.sources.base import FleetFix

    store_fixes(conn, [
        FleetFix("CVE-2026-1000", asks[0].package, asks[0].version, "fixed", "6.8.0-1030.32~22.04.1", "U-1"),
        FleetFix("CVE-2026-3000", "requests", "2.30.0", "unfixed"),
        FleetFix("CVE-2026-9999", "gone", "1", "fixed", "2"),  # no such detection: dropped
    ], NOW.isoformat())  # fmt: skip
    assert osv_asks(conn, NOW) == []  # answered today
    assert conn.execute("SELECT COUNT(*) FROM fleet_fixes").fetchone()[0] == 2
    for cve in ("CVE-2026-1000", "CVE-2026-3000"):
        conn.execute(
            "INSERT INTO threats (key, title, kev, exploit_maturity, first_seen, last_changed,"
            " fingerprint) VALUES (?, 't', 1, 'none', '2026-12-01', '2026-12-01', 'x')",
            (cve,),
        )
        conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES (?, ?)", (cve, cve))  # fmt: skip
    items = {i.cve: i for i in fleet_cves(conn, FleetRules(channels=["x"]))}
    assert items["CVE-2026-1000"].fixed_in == ["6.8.0-1030.32~22.04.1"]
    assert items["CVE-2026-3000"].fixed_in == [] and items["CVE-2026-3000"].no_fix


@settings(max_examples=int(os.environ.get("WALDO_FUZZ_EXAMPLES", "60")), deadline=None)
@given(data=st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(
        st.sampled_from(["id", "aliases", "affected", "package", "ecosystem", "name", "ranges", "events",
                         "fixed", "introduced"]), inner, max_size=5),
    max_leaves=30,
))  # fmt: skip
def test_odd_records_never_crash(data: Any) -> None:
    ask = OsvAsk("CVE-2026-1000", "linux-image-6.8.0-1021-aws", "6.8.0-1021.23", NOBLE)
    if isinstance(data, dict):
        assert distro_fix(data, ask).state in {"fixed", "unfixed", "unknown"}
        assert language_fix([data], ask).state in {"fixed", "unfixed", "unknown"}
