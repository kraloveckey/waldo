"""ENISA EUVD and VulnCheck KEV: the exploited signal from two more catalogues (ADR-073)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from waldo.config.schema import Source
from waldo.sources import build_source
from waldo.sources.base import SourceParseError, SourceState
from waldo.sources.euvd import EuvdSource, parse_date
from waldo.sources.euvd import to_events as euvd_events
from waldo.sources.http import FetchError
from waldo.sources.vulncheck import VulncheckKevSource
from waldo.sources.vulncheck import to_events as vulncheck_events

EUVD_ITEM = {
    "id": "EUVD-2026-1000", "aliases": "CVE-2026-1000\nGHSA-aaaa-bbbb-cccc\n",
    "description": "Example", "datePublished": "Dec 1, 2026, 9:15:00 AM",
    "exploitedSince": "Dec 3, 2026, 12:00:00 AM",
    "enisaIdVendor": [{"id": "v", "vendor": {"name": "Example Corp"}}],
    "enisaIdProduct": [{"id": "p", "product": {"name": "Example Product"}, "product_version": "<2.4.1"}],
}  # fmt: skip
KEV_ENTRY = {
    "vendorProject": "Example Corp", "product": "Example Product", "cve": ["CVE-2026-2000"],
    "date_added": "2026-12-10T00:00:00Z", "knownRansomwareCampaignUse": "Known",
    "vulncheck_reported_exploitation": [{"url": "https://news.example.org/a", "date_added": "2026-12-10"}],
    "vulncheck_xdb": [{"xdb_url": "https://vulncheck.com/xdb/abc", "exploit_type": "initial-access"}],
}  # fmt: skip


def source(kind: str, **extra: Any) -> Source:
    return Source.model_validate({"id": kind.replace("_", "-"), "type": kind, "tier": "A", "kind": "intel",
                                  "role": "enrich", **extra})  # fmt: skip


def test_euvd_records() -> None:
    assert parse_date("Apr 9, 2025, 12:00:00 AM") is not None
    assert parse_date("nonsense") is None
    (event,) = euvd_events([EUVD_ITEM, {"id": "EUVD-x", "aliases": "GHSA-only"}, "junk"], "euvd")
    assert event.ids == ["CVE-2026-1000", "EUVD-2026-1000"] and event.kind == "intel"
    assert (
        event.ssvc == {"Exploitation": "active"}
        and event.summary == "Exploited: ENISA EUVD, since 2026-12-03."
    )
    assert (event.vendor, event.product) == ("Example Corp", "Example Product")
    assert event.url == "https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-1000"


def test_euvd_pages_and_falls_back() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.url.path}?page={request.url.params['page']}")
        if request.url.path.endswith("/search"):
            return httpx.Response(404)
        page = int(request.url.params["page"])
        return httpx.Response(200, json={"items": [EUVD_ITEM] if page < 2 else [], "total": 2})

    plugin = build_source(source("euvd"))
    assert isinstance(plugin, EuvdSource)
    plugin.pause = 0
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = plugin.fetch(client, SourceState())
    assert seen == ["/api/search?page=0", "/api/vulnerabilities?page=0", "/api/search?page=1",
                    "/api/vulnerabilities?page=1"]  # fmt: skip
    assert len(result.events) == 2 and "2 exploited records of 2" in result.notes[0]
    html = httpx.MockTransport(lambda r: httpx.Response(200, text="<html>"))
    with httpx.Client(transport=html) as client, pytest.raises(SourceParseError):
        plugin.fetch(client, SourceState())


def test_vulncheck_entries() -> None:
    (event,) = vulncheck_events([KEV_ENTRY, {"cve": ["nope"]}, 7], "vulncheck-kev")
    assert event.ids == ["CVE-2026-2000"] and event.ssvc == {"Exploitation": "active"}
    assert event.summary == "Exploited: VulnCheck KEV, added 2026-12-10; ransomware use."
    assert [(r.type, r.url) for r in event.references] == [
        ("news", "https://news.example.org/a"), ("exploit", "https://vulncheck.com/xdb/abc"),
    ]  # fmt: skip


def test_vulncheck_needs_a_key_and_reads_changes_only() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.headers.get("Authorization") != "Bearer k":
            return httpx.Response(401)
        page = int(request.url.params["page"])
        return httpx.Response(
            200, json={"_meta": {"total_pages": 2}, "data": [KEV_ENTRY] if page == 1 else []}
        )

    no_key = build_source(source("vulncheck_kev"))
    assert isinstance(no_key, VulncheckKevSource)
    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(FetchError, match="no api key"),
    ):
        no_key.fetch(client, SourceState())
    plugin = build_source(source("vulncheck_kev", auth={"api_key": "k"}))
    assert isinstance(plugin, VulncheckKevSource)
    plugin.pause = 0
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = plugin.fetch(client, SourceState())
        assert "lastModStartDate" not in calls[0].url.params and len(calls) == 2
        plugin.fetch(client, first.state)
    assert first.state.cursor and calls[-1].url.params["lastModStartDate"]
    assert len(first.events) == 1
    wrong = build_source(source("vulncheck_kev", auth={"api_key": "bad"}))
    assert wrong is not None
    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(FetchError, match="wrong"),
    ):
        wrong.fetch(client, SourceState())
