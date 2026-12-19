"""NVD API 2.0 source (ADR-030): real records from the NVD feed format, windows and cursor."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from test_pipeline import NOW
from waldo.collect import collect
from waldo.config.loader import ConfigBundle, load_config
from waldo.pipeline import process
from waldo.sources.nvd import NvdSource, to_event
from waldo.store import connect, migrate

PAGE = json.loads((Path(__file__).parent / "fixtures" / "nvd" / "page.json").read_text())
PAN_OS = PAGE["vulnerabilities"][0]["cve"]
KERNEL = PAGE["vulnerabilities"][1]["cve"]
ENV = {"NVD_API_KEY": "nvd-test-key"}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(NvdSource, "sleep", staticmethod(lambda _: None))


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.errors
    return result.bundle


def test_pan_os_record() -> None:
    event = to_event(PAN_OS, "nvd")
    assert event is not None and event.ids == ["CVE-2024-3400"]
    assert all(c.source == "nvd" for c in event.cvss)  # the CNA's score comes from cvelist
    assert event.cwes[:1] == ["CWE-77"] or "CWE-77" in event.cwes
    pan = next(a for a in event.affected if a.product == "pan-os")
    assert pan.vendor == "paloaltonetworks" and len(pan.cpes) > 10
    # dozens of single builds collapse into one span instead of dozens of lines
    assert len(pan.versions) == 1 and pan.versions[0].version.startswith("10.2")
    kinds = {r.url: r.type for r in event.references}
    assert kinds["https://unit42.paloaltonetworks.com/cve-2024-3400/"] == "exploit"
    assert kinds["https://security.paloaltonetworks.com/CVE-2024-3400"] == "advisory"


def test_kernel_ranges() -> None:
    event = to_event(KERNEL, "nvd")
    assert event is not None
    kernel = event.affected[0]
    assert (kernel.vendor, kernel.product) == ("linux", "linux kernel")
    first = kernel.versions[0]
    assert (first.version, first.less_than) == ("6.1.69", "6.1.107")
    assert "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*" in event.cpes


def test_rejected_is_skipped() -> None:
    assert to_event({**PAN_OS, "vulnStatus": "Rejected"}, "nvd") is None


def api(pages: list[dict[str, object]], seen: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        assert request.headers["apiKey"] == "nvd-test-key"
        return httpx.Response(
            200, json=pages.pop(0) if pages else {**PAGE, "totalResults": 0, "vulnerabilities": []}
        )

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_collect_window_cursor_and_cpe_match(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    seen: list[str] = []
    runs = collect(conn, api([PAGE], seen), bundle, only={"nvd"}, force=True, now=NOW)
    assert runs[0].status == "ok", runs[0].error
    assert runs[0].new == 2
    query = parse_qs(urlparse(seen[0]).query)
    assert query["startIndex"] == ["0"] and query["resultsPerPage"] == ["500"]
    assert query["lastModStartDate"][0].endswith("+00:00")
    cursor = json.loads(
        conn.execute("SELECT cursor FROM sources_state WHERE source_id = 'nvd'").fetchone()[0]
    )
    assert cursor["index"] == 0 and cursor["end"] is None  # window finished: the next starts at its end
    process(conn, bundle, now=NOW)
    row = conn.execute("SELECT watch_id, how FROM matches WHERE threat_key = 'CVE-2024-45019'").fetchone()
    assert row is not None and row["watch_id"] == "linux-kernel" and row["how"] == "cpe"


def test_capped_run_resumes_inside_the_window(conn: sqlite3.Connection, config_dir: Path) -> None:
    text = (config_dir / "sources.yaml").read_text()
    text = text.replace("  - id: nvd\n    type: nvd\n", "  - id: nvd\n    type: nvd\n    max_records: 1\n")
    (config_dir / "sources.yaml").write_text(text)
    bundle = load_config(config_dir, env=ENV).bundle
    assert bundle is not None
    first = {**PAGE, "vulnerabilities": PAGE["vulnerabilities"][:1]}
    seen: list[str] = []
    runs = collect(conn, api([first], seen), bundle, only={"nvd"}, force=True, now=NOW)
    assert "history up to" in runs[0].notes[0]
    cursor = json.loads(
        conn.execute("SELECT cursor FROM sources_state WHERE source_id = 'nvd'").fetchone()[0]
    )
    assert cursor["index"] == 1 and cursor["end"] is not None
    seeding = json.loads(conn.execute("SELECT value FROM meta WHERE key = 'backlog_sources'").fetchone()[0])
    assert seeding == ["nvd"]


def test_error_shows_the_message_header(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    client = httpx.Client(transport=httpx.MockTransport(
        lambda _: httpx.Response(404, headers={"message": "Invalid apiKey <script>"})
    ))  # fmt: skip
    runs = collect(conn, client, bundle, only={"nvd"}, force=True, now=NOW)
    assert runs[0].status == "failed"
    assert "HTTP 404 (Invalid apiKey script)" in (runs[0].error or "")


def test_large_page_fits(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    """A real page is far larger than the 8 MB default cap of other sources."""
    big = {**PAGE, "padding": "x" * (12 * 1024 * 1024)}
    runs = collect(conn, api([big], []), bundle, only={"nvd"}, force=True, now=NOW)
    assert runs[0].status == "ok", runs[0].error


def test_unanalysed_nvd_record_does_not_match_by_description() -> None:
    """Real CVE-2026-59342: Spring Data MongoDB. NVD has no CPE yet; its description names MongoDB."""
    from waldo.config.schema import WatchItem
    from waldo.core.models import Event
    from waldo.match import CompiledItem, match_events
    from waldo.sources.cvelist import parse_record

    fixtures = Path(__file__).parent / "fixtures" / "spring"
    nvd = to_event(json.loads((fixtures / "nvd-CVE-2026-59342.json").read_text()), "nvd")
    cna = parse_record(json.loads((fixtures / "cvelist-CVE-2026-59342.json").read_text()), "cvelist")
    assert nvd is not None and cna is not None and nvd.affected == []
    mongodb = CompiledItem(WatchItem.model_validate({
        "id": "mongodb", "name": "MongoDB", "category": "service",
        "match": {"vendors": ["MongoDB", "MongoDB Inc."], "aliases": [r"\bmongodb\b"]},
    }))  # fmt: skip
    assert match_events([nvd], [mongodb]) == []
    assert match_events([nvd, cna], [mongodb]) == []
    news = Event(source_id="rss", guid="n1", kind="news", title="MongoDB patches a critical flaw", ids=[])
    assert match_events([news], [mongodb]) == []  # news never matches by itself (ADR-051)
    advisory = news.model_copy(update={"kind": "advisory", "source_id": "vendor"})
    assert [h.how for h in match_events([advisory], [mongodb])] == ["alias"]  # an advisory feed does


def test_a_multi_cve_advisory_does_not_name_the_product_of_each_cve() -> None:
    """CVE-2023-45648 is Apache Tomcat; an ICS advisory listing it also names Apache HTTP Server."""
    from waldo.config.schema import WatchItem
    from waldo.core.models import Affected, Event
    from waldo.match import CompiledItem, match_events

    asf = Affected(vendor="Apache Software Foundation", product="Apache Tomcat")
    record = Event(source_id="cvelist", guid="c1", kind="vuln", ids=["CVE-2023-45648"],
                   title="Apache Tomcat: Trailer header parsing too lenient",
                   summary="Improper Input Validation in Apache Tomcat.", affected=[asf])  # fmt: skip
    components = "Third-party components: Apache HTTP Server, Apache Tomcat"
    advisory = Event(source_id="cisa-advisories", guid="a1", kind="advisory", ids=["CVE-2023-45648"],
                     title="Vendor X appliance", summary=components)  # fmt: skip
    httpd = CompiledItem(WatchItem.model_validate({
        "id": "apache-httpd", "name": "Apache HTTP Server", "category": "service",
        "match": {"vendors": ["Apache", "Apache Software Foundation"],
                  "aliases": [r"apache http server|\bhttpd\b"]},
    }))  # fmt: skip
    tomcat = CompiledItem(WatchItem.model_validate({
        "id": "tomcat", "name": "Apache Tomcat", "category": "service",
        "match": {"vendors": ["Apache Software Foundation"], "aliases": [r"\btomcat\b"]},
    }))  # fmt: skip
    assert match_events([record, advisory], [httpd]) == []
    assert [h.watch_id for h in match_events([record, advisory], [httpd, tomcat])] == ["tomcat"]
    assert [h.how for h in match_events([advisory], [httpd])] == ["alias"]  # alone it is all we have
