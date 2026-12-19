import json
from pathlib import Path

import httpx
import pytest

from waldo.config.schema import Source
from waldo.sources import SourceParseError, SourceState, build_source
from waldo.sources.kev import KevSource, normalize_ghsa, parse_catalog

FIXTURE = Path(__file__).parent / "fixtures" / "kev" / "catalog.json"
PRIMARY = "https://kev.example/primary.json"
MIRROR = "https://kev.example/mirror.json"


def kev_config() -> Source:
    return Source.model_validate(
        {"id": "cisa-kev", "type": "kev", "tier": "A", "kind": "vuln", "urls": [PRIMARY, MIRROR]}
    )


def test_parse_real_catalog_slice() -> None:
    events, version, notes = parse_catalog(FIXTURE.read_bytes(), "cisa-kev")
    doc = json.loads(FIXTURE.read_text())
    assert len(events) == len(doc["vulnerabilities"]) == doc["count"]
    assert version == doc["catalogVersion"]
    assert notes == []
    for event in events:
        assert event.kind == "vuln"
        assert event.ids[0].startswith("CVE-")
        assert event.kev is not None
        assert event.published_at is not None and event.published_at.tzinfo is not None
        assert event.url and event.url.startswith("https://")


def test_references_drop_boilerplate_and_keep_vendor() -> None:
    events, _, _ = parse_catalog(FIXTURE.read_bytes(), "cisa-kev")
    for event in events:
        urls = [r.url for r in event.references]
        assert not any("news-events/directives" in u for u in urls), event.guid
        assert urls[-1].endswith(f"search_api_fulltext={event.guid}")
        assert len(urls) == len(set(urls))


def test_ghsa_ids_extracted_for_correlation() -> None:
    events, _, _ = parse_catalog(FIXTURE.read_bytes(), "cisa-kev")
    with_ghsa = [e for e in events if any(i.startswith("GHSA-") for i in e.ids)]
    assert with_ghsa, "fixture should contain entries that link a GitHub advisory"
    ghsa = next(i for i in with_ghsa[0].ids if i.startswith("GHSA-"))
    assert ghsa == normalize_ghsa(ghsa.upper())
    assert with_ghsa[0].url and "GHSA" in with_ghsa[0].url.upper()


def test_ransomware_flag() -> None:
    events, _, _ = parse_catalog(FIXTURE.read_bytes(), "cisa-kev")
    doc = json.loads(FIXTURE.read_text())
    known = {v["cveID"] for v in doc["vulnerabilities"] if v["knownRansomwareCampaignUse"] == "Known"}
    assert known
    assert {e.guid for e in events if e.kev and e.kev.ransomware} == known


def test_invalid_entries_are_noted_not_fatal() -> None:
    raw = json.dumps(
        {
            "count": 3,
            "vulnerabilities": [
                {"cveID": "not-a-cve", "dateAdded": "2026-01-01"},
                {"cveID": "CVE-2026-0001", "dateAdded": "yesterday"},
                {"cveID": "cve-2026-0002", "dateAdded": "2026-01-02", "notes": ""},
            ],
        }
    ).encode()
    events, _, notes = parse_catalog(raw, "k")
    assert [e.guid for e in events] == ["CVE-2026-0002"]
    assert len(notes) == 2


@pytest.mark.parametrize("raw", [b"<html>", b"[]", b'{"vulnerabilities": {}}'])
def test_malformed_document(raw: bytes) -> None:
    with pytest.raises(SourceParseError):
        parse_catalog(raw, "k")


def test_registry_builds_kev() -> None:
    assert isinstance(build_source(kev_config()), KevSource)


def test_fetch_falls_back_to_mirror_and_uses_etag() -> None:
    body = FIXTURE.read_bytes()
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("if-none-match")))
        if str(request.url) == PRIMARY:
            return httpx.Response(503)
        if request.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=body, headers={"etag": '"v1"'})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    source = KevSource(kev_config())

    first = source.fetch(client, SourceState())
    assert first.url == MIRROR and len(first.events) > 10
    assert first.state.etag == '"v1"' and first.state.last_url == MIRROR
    assert any("HTTP 503" in n for n in first.notes)

    second = source.fetch(client, first.state)
    assert second.not_modified and second.events == []
    # validators are sent only to the URL they came from
    assert seen[-2] == (PRIMARY, None)
    assert seen[-1] == (MIRROR, '"v1"')
