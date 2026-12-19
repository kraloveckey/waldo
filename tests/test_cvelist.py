import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from waldo.config.schema import Source
from waldo.sources import SourceState, build_source
from waldo.sources.cvelist import (
    Cursor,
    CvelistSource,
    parse_record,
    record_path,
    scan_delta_log,
)
from waldo.sources.jsonstream import JsonStreamError, iter_array

FIX = Path(__file__).parent / "fixtures" / "cvelist"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
REAL = ["CVE-2026-75801", "CVE-2024-22049", "CVE-2026-104796", "CVE-2026-133608", "CVE-2026-129424"]


def record(cve: str) -> dict[str, Any]:
    return json.loads((FIX / f"{cve}.json").read_text())


def config(**extra: Any) -> Source:
    return Source.model_validate(
        {
            "id": "cvelist",
            "type": "cvelist",
            "tier": "A",
            "kind": "vuln",
            "repo": "CVEProject/cvelistV5",
            "urls": [RAW + "deltaLog.json"],
            **extra,
        }
    )


# ---------------------------------------------------------------- helpers


def test_record_path() -> None:
    assert record_path("CVE-2026-133476") == "2026/133xxx/CVE-2026-133476.json"
    assert record_path("CVE-2021-0001") == "2021/0xxx/CVE-2021-0001.json"
    with pytest.raises(ValueError):
        record_path("../../etc/passwd")


def test_cursor_roundtrip_and_garbage() -> None:
    default = datetime(2026, 1, 1, tzinfo=UTC)
    c = Cursor(since=datetime(2026, 11, 20, 13, 0, tzinfo=UTC), retry={"CVE-2026-1": 1})
    assert Cursor.load(c.dump(), default) == c
    assert Cursor.load("not json", default).since == default
    assert Cursor.load(None, default).since == default


def test_iter_array_handles_any_chunking() -> None:
    items = [{"a": "ü€"}, {"b": [1, 2, {"c": "x,]"}]}, {"d": None}]
    raw = json.dumps(items, ensure_ascii=False).encode()
    for size in (1, 2, 3, 7, len(raw)):
        chunks = [raw[i : i + size] for i in range(0, len(raw), size)]
        assert list(iter_array(chunks)) == items


@pytest.mark.parametrize("raw", [b'{"a": 1}', b"", b'[{"a": 1}, {"b"'])
def test_iter_array_errors(raw: bytes) -> None:
    with pytest.raises(JsonStreamError):
        list(iter_array([raw]))


# ---------------------------------------------------------------- record parsing


def test_all_real_records_parse() -> None:
    for cve in REAL:
        event = parse_record(record(cve), "cvelist")
        assert event is not None and event.guid == cve
        assert event.url == f"https://www.cve.org/CVERecord?id={cve}"
        assert event.title and event.summary and event.published_at is not None


def test_ghsa_purl_adp_cvss_and_ssvc() -> None:
    event = parse_record(record("CVE-2024-22049"), "cvelist")
    assert event is not None
    assert event.ids == ["CVE-2024-22049", "GHSA-5pq7-52mg-hr42"]
    assert event.purls == ["pkg:gem/httparty"]
    assert [(c.source, c.version, c.score) for c in event.cvss] == [("adp:CISA-ADP", "3.1", 5.3)]
    assert event.ssvc["Exploitation"] == "poc"
    assert event.affected[0].versions[0].less_than == "0.21.0"


def test_cpes_vendor_product_and_patch_reference() -> None:
    event = parse_record(record("CVE-2026-75801"), "cvelist")
    assert event is not None
    assert event.vendor == "IBM" and event.product == "watsonx.data"
    assert event.cpes == ["cpe:2.3:a:ibm:watsonxdata:2.4.0:*:*:*:*:*:*:*"]
    assert [c.source for c in event.cvss] == ["cna"]
    assert event.references[0].type == "patch"  # tags [vendor-advisory, patch]: patch wins


def test_exploit_reference_tag() -> None:
    event = parse_record(record("CVE-2026-104796"), "cvelist")
    assert event is not None
    assert any(r.type == "exploit" for r in event.references)


def test_multiple_cvss_versions() -> None:
    event = parse_record(record("CVE-2026-133608"), "cvelist")
    assert event is not None
    assert {c.version for c in event.cvss} == {"2.0", "3.0", "3.1", "4.0"}


def test_rejected_is_skipped_and_garbage_rejected() -> None:
    assert parse_record(record("CVE-2026-999001"), "cvelist") is None
    with pytest.raises(ValueError):
        parse_record({"foo": 1}, "cvelist")


# ---------------------------------------------------------------- delta log scanning


def delta_entry(ts: datetime, new: list[str], updated: list[str] | None = None) -> dict[str, Any]:
    def item(cve: str) -> dict[str, str]:
        return {"cveId": cve, "githubLink": "https://evil.example/" + cve}  # must never be followed

    return {
        "fetchTime": ts.isoformat().replace("+00:00", "Z"),
        "new": [item(c) for c in new],
        "updated": [item(c) for c in updated or []],
        "error": [],
    }


def test_real_delta_log_head_parses() -> None:
    head = json.loads((FIX / "deltaLog.head.json").read_text())
    oldest = datetime.fromisoformat(head[-1]["fetchTime"].replace("Z", "+00:00"))
    scan = scan_delta_log([json.dumps(head).encode()], oldest - timedelta(seconds=1), 2000)
    assert scan.changed and all(c.startswith("CVE-") for c in scan.changed)


def test_scan_stops_early_without_reading_everything() -> None:
    now = datetime(2026, 11, 20, 13, 0, tzinfo=UTC)
    entries = [delta_entry(now - timedelta(minutes=10 * i), [f"CVE-2026-{1000 + i}"]) for i in range(500)]
    raw = json.dumps(entries).encode()
    chunks = [raw[i : i + 1024] for i in range(0, len(raw), 1024)]
    consumed = {"n": 0}

    def gen() -> Iterator[bytes]:
        for c in chunks:
            consumed["n"] += 1
            yield c

    scan = scan_delta_log(gen(), now - timedelta(minutes=25), 2000)
    assert scan.changed == ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"]
    assert scan.reached_cursor and scan.newest == now
    assert consumed["n"] < len(chunks) / 10


def test_scan_max_records_and_gap() -> None:
    now = datetime(2026, 11, 20, 13, 0, tzinfo=UTC)
    entries = [delta_entry(now, [f"CVE-2026-{1000 + i}" for i in range(10)])]
    scan = scan_delta_log([json.dumps(entries).encode()], now - timedelta(days=60), 4)
    assert len(scan.changed) == 4 and scan.truncated == 6
    assert not scan.reached_cursor


# ---------------------------------------------------------------- source end to end


class Repo:
    """Mock raw.githubusercontent.com for the cvelist repository."""

    def __init__(self, log: list[dict[str, Any]], records: dict[str, dict[str, Any]]) -> None:
        self.log = log
        self.records = records
        self.fail: set[str] = set()
        self.urls: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.urls.append(url)
        if url == RAW + "deltaLog.json":
            return httpx.Response(200, content=json.dumps(self.log).encode())
        cve = url.rsplit("/", 1)[-1].removesuffix(".json")
        if url.startswith(RAW) and cve in self.records and cve not in self.fail:
            return httpx.Response(200, json=self.records[cve])
        return httpx.Response(404)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


def test_registry_builds_cvelist() -> None:
    assert isinstance(build_source(config()), CvelistSource)


def test_fetch_backfill_retry_and_cursor() -> None:
    now = datetime.now(UTC)
    log = [
        delta_entry(now - timedelta(minutes=5), ["CVE-2026-75801"], ["CVE-2024-22049"]),
        delta_entry(now - timedelta(minutes=50), ["CVE-2026-104796", "CVE-2026-999001"]),
        delta_entry(now - timedelta(hours=5), ["CVE-2026-133608"]),  # older than the 2h backfill
    ]
    repo = Repo(log, {c: record(c) for c in [*REAL, "CVE-2026-999001"]})
    repo.fail.add("CVE-2026-104796")
    source = CvelistSource(config())

    first = source.fetch(repo.client(), SourceState())
    assert sorted(e.guid for e in first.events) == ["CVE-2024-22049", "CVE-2026-75801"]
    assert not any("evil.example" in u for u in repo.urls), "feed-supplied URLs must not be followed"
    assert not any("133608" in u for u in repo.urls), "backfill window must be respected"
    assert any("will retry" in n for n in first.notes)
    assert any("rejected" in n for n in first.notes)
    cursor = json.loads(first.state.cursor or "{}")
    assert cursor["retry"] == {"CVE-2026-104796": 1}

    # nothing new in the log, the failed record now succeeds
    repo.fail.clear()
    second = source.fetch(repo.client(), first.state)
    assert [e.guid for e in second.events] == ["CVE-2026-104796"]
    assert json.loads(second.state.cursor or "{}")["retry"] == {}


def test_gives_up_after_three_attempts() -> None:
    now = datetime.now(UTC)
    repo = Repo([delta_entry(now - timedelta(minutes=1), ["CVE-2026-104796"])], {})
    source = CvelistSource(config())
    state = SourceState()
    for _ in range(3):
        result = source.fetch(repo.client(), state)
        state = result.state
    assert any("giving up" in n for n in result.notes)
    assert json.loads(state.cursor or "{}")["retry"] == {}
