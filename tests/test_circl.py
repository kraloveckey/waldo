"""CIRCL Vulnerability-Lookup sightings (ADR-068)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from test_pipeline import cve_event, store
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import Source
from waldo.correlate import build_threat
from waldo.sources import build_source
from waldo.sources.base import SourceParseError, SourceState
from waldo.sources.circl import CirclSource, to_events
from waldo.sources.http import FetchError
from waldo.store import connect, migrate

SIGHTINGS = [
    {"type": "exploited", "vulnerability": "CVE-2026-1111", "creation_timestamp": "2026-12-15T10:00:00Z",
     "source": "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-12-15)"},
    {"type": "exploited", "vulnerability": "cve-2026-1111", "creation_timestamp": "2026-12-14T09:00:00Z",
     "source": "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/1"},
    {"type": "exploited", "vulnerability": "CVE-2026-4444", "creation_timestamp": "2026-12-15T09:00:00Z",
     "source": "https://t.me/somechannel/42"},
    {"type": "published-proof-of-concept", "vulnerability": "CVE-2026-5555",
     "creation_timestamp": "2026-12-15T11:00:00Z", "source": "https://t.me/somechannel/43"},
    {"type": "published-proof-of-concept", "vulnerability": "CVE-2026-2222",
     "creation_timestamp": "2026-12-15T11:00:00Z", "source": "https://github.com/someone/CVE-2026-2222"},
    {"type": "seen", "vulnerability": "CVE-2026-3333", "creation_timestamp": "2026-12-15T12:00:00Z",
     "source": "https://infosec.exchange/@x/1"},
    {"type": "exploited", "vulnerability": "not-an-id", "source": "x"},
]  # fmt: skip


def source() -> Source:
    return Source.model_validate({"id": "circl-sightings", "type": "circl", "tier": "B", "kind": "intel",
                                  "role": "enrich", "urls": ["https://vulnerability.circl.lu/api"],
                                  "interval": "2h"})  # fmt: skip


def test_events_per_vulnerability_and_type() -> None:
    events = to_events(SIGHTINGS, "circl-sightings")
    assert [(e.ids, e.ssvc) for e in events] == [
        (["CVE-2026-1111"], {"Exploitation": "active"}),
        (["CVE-2026-2222"], {"Exploitation": "poc"}),
    ]  # "seen", broken ids and claims from untrusted reporters (a Telegram channel) are left out
    exploited, poc = events
    assert exploited.published_at is not None and exploited.published_at.day == 14
    assert exploited.summary is not None
    assert "Shadowserver honeypots" in exploited.summary and "known-exploited catalogue" in exploited.summary
    assert [r.url for r in exploited.references] == [
        "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/1"
    ]
    assert poc.references[0].type == "poc"  # a GitHub link: the exploit feed can use it


def test_fetch_pages_and_cursor() -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        calls.append(params)
        if params["type"] == "exploited" and params["page"] == "1":
            return httpx.Response(200, json={"data": [SIGHTINGS[0]] * 100, "metadata": {"count": 101}})
        if params["type"] == "exploited" and params["page"] == "2":
            return httpx.Response(200, json={"data": [SIGHTINGS[1]]})
        return httpx.Response(200, json={"data": [SIGHTINGS[4]]})

    plugin = build_source(source())
    assert isinstance(plugin, CirclSource)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = plugin.fetch(client, SourceState(cursor="2026-12-14"))
    assert [c["page"] for c in calls if c["type"] == "exploited"] == ["1", "2"]
    assert all(c["date_from"] == "2026-12-14" for c in calls)
    assert len(result.events) == 2 and result.state.cursor is not None
    with (
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as client,
        pytest.raises(FetchError),
    ):
        plugin.fetch(client, SourceState())
    html = httpx.MockTransport(lambda r: httpx.Response(200, text="<html>"))
    with httpx.Client(transport=html) as client, pytest.raises(SourceParseError):
        plugin.fetch(client, SourceState())


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "c.db")
    migrate(c)
    yield c
    c.close()


def test_a_sighting_makes_a_threat_exploited(config_dir: Path) -> None:
    """A cvelist record says 'Exploitation: none'; CIRCL saw it exploited: active wins."""
    cve = cve_event("CVE-2026-1111", "Keycloak", "Keycloak", ssvc={"Exploitation": "none"})
    circl = to_events(SIGHTINGS[:2], "circl-sightings")[0]
    types = {"cvelist": "cvelist", "circl-sightings": "circl"}
    threat = build_threat("CVE-2026-1111", [cve, circl], types)
    assert threat.ssvc_exploitation == "active" and threat.exploit_maturity == "exploited"
    alone = build_threat("CVE-2026-1111", [cve], types)
    assert alone.ssvc_exploitation == "none"


def test_matched_and_seen_exploited_is_critical(conn: sqlite3.Connection, config_dir: Path) -> None:
    from waldo.pipeline import process

    result = load_config(config_dir, env={})
    bundle: ConfigBundle | None = result.bundle
    assert bundle is not None
    store(conn, cve_event("CVE-2026-1111", "Keycloak", "Keycloak", ssvc={"Exploitation": "none"}),
          *to_events(SIGHTINGS[:2], "circl-sightings"))  # fmt: skip
    process(conn, bundle)
    row = conn.execute("SELECT level, reasons FROM findings WHERE threat_key = 'CVE-2026-1111'").fetchone()
    assert row is not None and row["level"] == 5 and "active exploitation" in row["reasons"]


def test_reset_rebuilds_threats_without_the_source(conn: sqlite3.Connection, config_dir: Path) -> None:
    from datetime import UTC, datetime

    from waldo.collect import reset_source
    from waldo.pipeline import process

    bundle = load_config(config_dir, env={}).bundle
    assert bundle is not None
    store(conn, cve_event("CVE-2026-1111", "Keycloak", "Keycloak", ssvc={"Exploitation": "none"}),
          *to_events(SIGHTINGS[:3], "circl-sightings"))  # fmt: skip
    process(conn, bundle)
    assert conn.execute("SELECT ssvc_exploitation FROM threats").fetchone()[0] == "active"
    types = {s.id: s.type for s in bundle.sources.sources} | {"circl-sightings": "circl"}
    events, threats = reset_source(conn, "circl-sightings", types, datetime.now(UTC))
    assert (events, threats) == (1, 1)
    rows = conn.execute("SELECT key, ssvc_exploitation FROM threats").fetchall()
    assert [tuple(r) for r in rows] == [("CVE-2026-1111", "none")]
    assert conn.execute("SELECT COUNT(*) FROM refs WHERE source_id = 'circl-sightings'").fetchone()[0] == 0
