"""Installed versions against affected ranges (ADR-039)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from waldo.config.schema import WatchItem
from waldo.core.models import Affected, Event, VersionRange
from waldo.sources.wazuh import read_versions
from waldo.store import connect, migrate
from waldo.versions import contains, key, owns, ranges_for, upstream, verdict


def item(**match: object) -> WatchItem:
    return WatchItem.model_validate({"id": "tomcat", "name": "Apache Tomcat", "category": "service",
                                     "match": {"aliases": [r"\btomcat\d*\b"], **match}})  # fmt: skip


def test_upstream_versions() -> None:
    assert upstream("1:2.25.1-1ubuntu3.14") == "2.25.1"
    assert upstream("9.0.58-1ubuntu0.2+esm2") == "9.0.58"
    assert key("150.0.7871.125") == (150, 0, 7871, 125) and key("2.0.0") == key("2.0")
    assert key("26.0.1.25A362") == (26, 0, 1, 25) and key("abc") is None


def test_ranges() -> None:
    r = VersionRange(version="9.0.0", less_than="9.0.99", status="affected")
    assert contains(r, key("9.0.58")) is True and contains(r, key("9.0.99")) is False  # type: ignore[arg-type]
    assert contains(VersionRange(version="0", less_than_or_equal="10.1.2"), key("10.1.2")) is True  # type: ignore[arg-type]
    assert contains(VersionRange(version="9.0.58"), key("9.0.58")) is True  # type: ignore[arg-type]
    assert contains(VersionRange(version="*"), key("1")) is None  # type: ignore[arg-type]


def test_verdicts() -> None:
    affected = [VersionRange(version="9.0.0", less_than="9.0.99", status="affected"),
                VersionRange(version="10.1.0", less_than="10.1.35", status="affected")]  # fmt: skip
    assert verdict(["9.0.58-1ubuntu0.2"], affected, False) == "affected"
    assert verdict(["9.0.99", "10.1.40"], affected, False) == "not_affected"
    assert verdict(["9.0.99", "9.0.58"], affected, False) == "affected"  # one host is enough
    assert verdict(["9.0.99"], [VersionRange(version="*", status="affected")], False) == "unknown"
    assert verdict([], affected, False) == "unknown" and verdict(["x"], affected, False) == "unknown"
    assert verdict(["9.0.99"], affected, True) == "affected"  # Wazuh found it: backports and all
    assert verdict(["0.72"], [VersionRange(version="8", less_than="8.0.401", status="affected")], False) == (
        "unknown"
    )  # below the range: maybe another product with the same name, never "not affected"


def test_which_packages_belong_to_an_item() -> None:
    tomcat = item()
    assert owns(tomcat, "tomcat9") and owns(tomcat, "tomcat9-common")  # family: tomcat9
    assert not owns(tomcat, "libtomcat9-java")  # a partial match is not enough
    match = {"aliases": [r"\bdocker\b"], "packages": ["docker-ce"]}
    docker = WatchItem.model_validate(
        {"id": "docker", "name": "Docker", "category": "service", "match": match}
    )
    assert owns(docker, "docker-ce") and not owns(docker, "docker")  # an explicit list is the whole truth
    auto = WatchItem.model_validate({"id": "docker", "name": "Docker", "category": "service",
                                     "match": {"aliases": [r"\bdocker\b"]}})  # fmt: skip
    assert owns(auto, "docker") and not owns(auto, "python3-docker")


def test_only_the_items_own_ranges_count() -> None:
    event = Event(source_id="cvelist", guid="g", kind="vuln", title="t", affected=[
        Affected(vendor="Apache Software Foundation", product="Apache Tomcat",
                 versions=[VersionRange(version="9.0.0", less_than="9.0.99", status="affected")]),
        Affected(vendor="Other", product="Something else",
                 versions=[VersionRange(version="0", less_than="99", status="affected")]),
    ])  # fmt: skip
    assert [r.less_than for r in ranges_for(item(), [event])] == ["9.0.99"]


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "v.db")
    migrate(c)
    yield c
    c.close()


def test_inventory_is_paged() -> None:
    pages = [
        {"aggregations": {"pv": {"after_key": {"name": "b", "version": "1"}, "buckets": [
            {"key": {"name": "a", "version": "1"}, "hosts": {"value": 3}},
            {"key": {"name": "b", "version": "1"}, "hosts": {"value": 1}}]}}},
        {"aggregations": {"pv": {"buckets": []}}},
    ]  # fmt: skip
    afters: list[object] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        afters.append(json.loads(request.content)["aggs"]["pv"]["composite"].get("after"))
        return httpx.Response(200, json=pages.pop(0))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert read_versions(client, "https://idx:9200") == [("a", "1", 3), ("b", "1", 1)]
    assert afters == [None, {"name": "b", "version": "1"}]
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(403))) as client:
        assert read_versions(client, "https://idx:9200") is None


def test_each_package_against_its_own_product() -> None:
    from waldo.versions import Installed, pairs_for

    entries = [("TeamViewer TeamViewer", [VersionRange(version="0", less_than="15.70", status="affected")])]
    found = [
        Installed("TeamViewer", "15.84.6", 5),
        Installed("AnyDesk", "9.2.1", 3),
        Installed("x", "1", None),
    ]
    pairs = pairs_for(found, entries)
    assert [p[0].package for p in pairs] == ["TeamViewer", "x"]  # not AnyDesk; deployed.version always


def test_probes_read_header_json_and_regex() -> None:
    from waldo.config.schema import VersionProbe
    from waldo.probes import ProbeError, ask

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(403, headers={"X-Jenkins": "2.495"})
        if request.url.path == "/api/health":
            return httpx.Response(200, json={"database": "ok", "version": "13.2.4"})
        return httpx.Response(200, text="<footer>Uptime Kuma v2.0.0-beta.3</footer>")

    def probe(**kw: object) -> VersionProbe:
        return VersionProbe.model_validate({"url": "https://x.lan" + str(kw.pop("path")), **kw})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert ask(probe(path="/login", header="X-Jenkins"), client) == "2.495"  # even on a 403
        assert ask(probe(path="/api/health", json_path="version"), client) == "13.2.4"
        assert ask(probe(path="/", regex=r"Kuma (v[\d.]+\S*)"), client) == "2.0.0-beta.3"
        with pytest.raises(ProbeError, match="no X-Other header"):
            ask(probe(path="/login", header="X-Other"), client)
