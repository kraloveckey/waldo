"""Metasploit, Exploit-DB and Nuclei: ready-made exploits make a threat weaponized (ADR-058)."""

from __future__ import annotations

import json

import httpx
import pytest

from waldo.config.schema import Source
from waldo.core.models import Event, Reference
from waldo.correlate import exploit_maturity
from waldo.notify.message import exploit_label
from waldo.sources import build_source
from waldo.sources.base import SourceParseError, SourceState
from waldo.sources.weaponized import parse_exploitdb, parse_metasploit, parse_nuclei

MSF = json.dumps(
    {
        "exploit_multi/http/example_rce": {
            "name": "Example Server Unauthenticated RCE",
            "fullname": "exploit/multi/http/example_rce",
            "type": "exploit",
            "disclosure_date": "2026-11-02",
            "description": "  Runs a command.  ",
            "references": ["CVE-2026-1111", "URL-https://example.org/advisory", "cve-2026-1112"],
            "path": "/modules/exploits/multi/http/example_rce.rb",
        },
        "auxiliary_scanner/http/example_check": {
            "name": "Example Version Check",
            "fullname": "auxiliary/scanner/http/example_check",
            "type": "auxiliary",
            "disclosure_date": None,
            "references": ["CVE-2025-2222"],
            "path": "/modules/auxiliary/scanner/http/example_check.rb",
        },
        "post_linux/gather/example": {
            "name": "Gather",
            "type": "post",
            "references": ["CVE-2026-3333"],
            "path": "/x.rb",
        },
        "exploit_windows/old/no_cve": {
            "name": "No CVE",
            "type": "exploit",
            "references": ["OSVDB-1"],
            "path": "/y.rb",
        },
    }
).encode()

EDB = (
    b"id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,"
    b"tags,aliases,screenshot_url,application_url,source_url\n"
    b'51234,exploits/php/webapps/51234.py,"Example CMS 3.1 - RCE",2026-10-01,someone,webapps,php,,'
    b"2026-10-01,2026-10-01,1,CVE-2026-4444;OSVDB-9,,,,,\n"
    b'51235,exploits/linux/local/51235.c,"Example - LPE",2026-10-02,someone,local,linux,,'
    b"2026-10-02,2026-10-02,0,CVE-2026-5555,,,,,\n"
    b'51236,exploits/linux/dos/51236.txt,"No id",2026-10-03,someone,dos,linux,,'
    b"2026-10-03,2026-10-03,1,,,,,,\n"
)

NUCLEI = (
    b'{"ID":"CVE-2026-6666","Info":{"Name":"Example Panel - Auth Bypass","Severity":"critical",'
    b'"Description":"Bypass.\\n"},"file_path":"http/cves/2026/CVE-2026-6666.yaml"}\n'
    b'{"ID":"not-a-cve","Info":{"Name":"Misc"},"file_path":"http/misc/x.yaml"}\n'
)


def test_metasploit_modules() -> None:
    events = list(parse_metasploit(MSF, "metasploit"))
    assert [e.ids for e in events] == [
        ["CVE-2026-1111", "CVE-2026-1112"],
        ["CVE-2025-2222"],
    ]  # no post, no CVE
    rce, check = events
    assert rce.guid == "exploit/multi/http/example_rce" and rce.kind == "intel"
    assert (
        rce.url
        == "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/example_rce.rb"
    )
    assert rce.summary == "Runs a command." and rce.published_at is not None
    assert (rce.references[0].type, rce.references[0].verified) == ("exploit", True)
    assert (check.references[0].type, check.published_at) == ("scanner", None)
    with pytest.raises(SourceParseError):
        list(parse_metasploit(b"[1, 2]", "metasploit"))


def test_exploitdb_entries() -> None:
    events = list(parse_exploitdb(EDB, "exploitdb"))
    assert [e.ids for e in events] == [["CVE-2026-4444", "EDB-51234"], ["CVE-2026-5555", "EDB-51235"]]
    verified, plain = events
    assert verified.url == "https://www.exploit-db.com/exploits/51234" and verified.references[0].verified
    assert plain.references[0].type == "exploit" and not plain.references[0].verified
    with pytest.raises(SourceParseError, match="columns"):
        list(parse_exploitdb(b"a,b\n1,2\n", "exploitdb"))


def test_nuclei_templates() -> None:
    events = list(parse_nuclei(NUCLEI, "nuclei-templates"))
    assert len(events) == 1 and events[0].ids == ["CVE-2026-6666"]
    assert (
        events[0].url
        == "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-6666.yaml"
    )
    assert (events[0].references[0].type, events[0].references[0].verified) == ("scanner", True)
    with pytest.raises(SourceParseError):
        list(parse_nuclei(b"<html>rate limited</html>", "nuclei-templates"))


def _event(*refs: Reference) -> Event:
    return Event(
        source_id="s", guid="g", kind="intel", title="t", ids=["CVE-2026-1111"], references=list(refs)
    )


def test_maturity() -> None:
    poc = Reference(url="https://github.com/a/b", type="poc", source_id="s")
    edb = Reference(url="https://www.exploit-db.com/exploits/1", type="exploit", source_id="s")
    msf = Reference(
        url="https://github.com/rapid7/metasploit-framework/x", type="exploit", source_id="s", verified=True
    )
    tpl = Reference(
        url="https://github.com/projectdiscovery/nuclei-templates/x",
        type="scanner",
        source_id="s",
        verified=True,
    )
    assert exploit_maturity([_event(poc)]) == "poc"
    assert exploit_maturity([_event(edb)]) == "poc"  # unverified Exploit-DB entry
    assert exploit_maturity([_event(poc), _event(msf)]) == "weaponized"
    assert exploit_maturity([_event(tpl)]) == "weaponized"
    assert (
        exploit_maturity([_event(Reference(url="https://x.example/s", type="scanner", source_id="s"))])
        == "none"
    )


def test_labels() -> None:
    assert exploit_label(
        "exploit", "https://github.com/rapid7/metasploit-framework/blob/master/m.rb", True
    ) == ("Metasploit module")
    assert exploit_label("exploit", "https://www.exploit-db.com/exploits/51234", True) == "Exploit-DB 51234"
    assert (
        exploit_label("exploit", "https://www.exploit-db.com/exploits/7", False)
        == "Exploit-DB 7 (unverified)"
    )
    assert exploit_label(
        "scanner", "https://github.com/projectdiscovery/nuclei-templates/blob/main/a", True
    ) == ("Nuclei template")
    assert exploit_label("poc", "https://github.com/a/b", False) == "PoC (unverified) – github.com"


def _source(type_: str, **kw: object) -> Source:
    return Source.model_validate(
        {
            "id": f"{type_}-x",
            "type": type_,
            "tier": "A",
            "kind": "intel",
            "role": "enrich",
            "interval": "6h",
            **kw,
        }
    )


def test_fetch_uses_etag_and_backfill(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    from conftest import frozen_datetime
    from waldo.sources import weaponized

    monkeypatch.setattr(weaponized, "datetime", frozen_datetime(datetime(2026, 12, 1, tzinfo=UTC)))
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("if-none-match"))
        if request.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=MSF, headers={"etag": '"v1"'})

    source = build_source(_source("metasploit", backfill="200d"))
    assert source is not None
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = source.fetch(client, SourceState())
        assert [e.ids for e in first.events] == [
            ["CVE-2026-1111", "CVE-2026-1112"]
        ]  # 2025 dropped by backfill
        again = source.fetch(client, first.state)
    assert again.not_modified and seen == [None, '"v1"']
    assert {build_source(_source(t)).__class__.__name__ for t in ("exploitdb", "nuclei")} == {  # type: ignore[union-attr]
        "ExploitdbSource",
        "NucleiSource",
    }


def test_sigma_rules_by_cve() -> None:
    import json as _json

    from waldo.sources.weaponized import parse_sigma

    tree = {"tree": [
        {"path": "rules-emerging-threats/2026/Exploits/CVE-2026-1000/proc_creation_lnx_cve_2026_1000.yml",
         "type": "blob"},
        {"path": "rules-emerging-threats/2026/Exploits/CVE-2026-1000/web_cve_2026_1000.yml", "type": "blob"},
        {"path": "rules-emerging-threats/2026/Exploits/CVE-2026-1000", "type": "tree"},
        {"path": "deprecated/windows/old_CVE-2020-0001.yml", "type": "blob"},
        {"path": "rules/windows/process_creation/proc_creation_win_susp.yml", "type": "blob"},
    ]}  # fmt: skip
    (event,) = list(parse_sigma(_json.dumps(tree).encode()))
    assert event.ids == ["CVE-2026-1000"] and event.kind == "intel" and len(event.references) == 2
    assert all(r.type == "scanner" and not r.verified for r in event.references)
    assert event.references[0].url.startswith("https://github.com/SigmaHQ/sigma/blob/master/rules-emerging")
    with pytest.raises(SourceParseError):
        list(parse_sigma(b"<html>"))
