"""GitHub Advisory Database source (ADR-029): paging, mapping, matching by package URL."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from conftest import frozen_datetime
from test_pipeline import NOW
from waldo.collect import collect
from waldo.config.loader import ConfigBundle, load_config
from waldo.notify.message import build_message
from waldo.pipeline import process
from waldo.sources import ghsa
from waldo.sources.ghsa import parse_range, purl, to_event
from waldo.store import connect, migrate

FIX = Path(__file__).parent / "fixtures" / "ghsa"
PAGE1 = json.loads((FIX / "page1.json").read_text())
PAGE2 = json.loads((FIX / "page2.json").read_text())
ENV = {"GITHUB_TOKEN": "ghp_test"}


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


def test_purl_per_ecosystem() -> None:
    assert purl("maven", "org.keycloak:keycloak-services") == "pkg:maven/org.keycloak/keycloak-services"
    assert purl("pip", "Some_Package") == "pkg:pypi/some-package"
    assert purl("npm", "@example/merge") == "pkg:npm/%40example/merge"
    assert purl("go", "github.com/x/y") == "pkg:golang/github.com/x/y"
    assert purl("other", "x") is None


def test_version_ranges() -> None:
    r = parse_range(">= 26.0.0, < 26.4.18", "26.4.18")
    assert (r.version, r.less_than, r.status) == ("26.0.0", "26.4.18", "affected")
    r = parse_range("<= 3.1.0", None)
    assert (r.version, r.less_than_or_equal) == ("0", "3.1.0")
    r = parse_range("= 1.2.0", "1.2.1")
    assert (r.version, r.less_than_or_equal, r.less_than) == ("1.2.0", "1.2.0", None)
    assert parse_range("> 1.0", "2.0").less_than == "2.0"  # no upper bound: closed by the fix


def test_advisory_to_event() -> None:
    event = to_event(PAGE1[0], "ghsa")
    assert event is not None
    assert event.ids == ["GHSA-f5r2-9q7x-4jmm", "CVE-2026-120984"]
    assert event.purls == ["pkg:maven/org.keycloak/keycloak-services"]
    assert [(c.source, c.version, c.score) for c in event.cvss] == [("ghsa", "3.1", 7.2)]  # empty v4 dropped
    assert event.cwes == ["CWE-94"]
    assert event.summary is not None and event.summary.startswith("A flaw was found")
    assert [r.type for r in event.references] == ["advisory", "patch", "other"]
    assert to_event(PAGE2[0], "ghsa") is None  # withdrawn
    npm = to_event(PAGE1[1], "ghsa")
    assert npm is not None and npm.ids == ["GHSA-x7hr-w5r2-h6wg"] and npm.cvss[0].score == 6.5


def mock_api(seen: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        assert request.headers["Authorization"] == "Bearer ghp_test"
        if "after=" in str(request.url):
            return httpx.Response(200, json=PAGE2)
        nxt = '<https://api.github.com/advisories?after=Y3Vyc29y&per_page=100>; rel="next"'
        return httpx.Response(200, json=PAGE1, headers={"Link": nxt})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_collect_pages_and_moves_the_cursor(
    conn: sqlite3.Connection, bundle: ConfigBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ghsa, "datetime", frozen_datetime(NOW))  # the backfill counts from now
    seen: list[str] = []
    runs = collect(conn, mock_api(seen), bundle, only={"ghsa"}, force=True, now=NOW)
    assert runs[0].status == "ok", runs[0].error
    assert runs[0].new == 2  # the withdrawn one is skipped
    assert len(seen) == 2
    query = parse_qs(urlparse(seen[0]).query)
    assert query["sort"] == ["updated"] and query["direction"] == ["asc"] and query["type"] == ["reviewed"]
    assert query["updated"][0].startswith(">=")
    cursor = conn.execute("SELECT cursor FROM sources_state WHERE source_id = 'ghsa'").fetchone()[0]
    assert cursor.startswith("2026-11-22")  # the newest updated_at read, withdrawn included

    seen.clear()
    collect(conn, mock_api(seen), bundle, only={"ghsa"}, force=True, now=NOW)
    assert parse_qs(urlparse(seen[0]).query)["updated"] == [">=2026-11-22"]


def test_package_match_and_fixed_versions(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    collect(conn, mock_api([]), bundle, only={"ghsa"}, force=True, now=NOW)
    process(conn, bundle, now=NOW)
    row = conn.execute("SELECT id, watch_id FROM findings WHERE threat_key = 'CVE-2026-120984'").fetchone()
    assert row is not None and row["watch_id"] == "keycloak"
    message = build_message(conn, row["id"], bundle)
    assert message.affected == ["org.keycloak:keycloak-services >= 26.0.0, < 26.4.18, < 25.0.12"]
    assert message.fixed_in == ["26.4.18", "25.0.12"]
    assert message.cwe == "CWE-94 code injection"


def test_history_over_several_runs_stays_history(conn: sqlite3.Connection, config_dir: Path) -> None:
    """A capped first run leaves a backlog: the next runs are still history until the source catches up."""
    text = (config_dir / "sources.yaml").read_text()
    text = text.replace(
        "  - id: ghsa\n    type: ghsa\n", "  - id: ghsa\n    type: ghsa\n    max_records: 1\n"
    )
    (config_dir / "sources.yaml").write_text(text)
    bundle = load_config(config_dir, env=ENV).bundle
    assert bundle is not None
    process(conn, bundle, now=NOW)  # database seeded

    def seeding() -> set[str]:
        row = conn.execute("SELECT value FROM meta WHERE key = 'seed_sources'").fetchone()
        return set(json.loads(row[0])) if row else set()

    pages = iter([(PAGE1[:1], True), (PAGE1[1:], False), ([], False)])

    def handler(request: httpx.Request) -> httpx.Response:
        body, more = next(pages)
        link = {"Link": '<https://api.github.com/advisories?after=x>; rel="next"'} if more else {}
        return httpx.Response(200, json=body, headers=link)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    collect(conn, client, bundle, only={"ghsa"}, force=True, now=NOW)  # stopped at the cap
    assert "ghsa" in seeding()
    process(conn, bundle, now=NOW)
    collect(conn, client, bundle, only={"ghsa"}, force=True, now=NOW)  # second run: rest of history
    assert "ghsa" in seeding()
    result = process(conn, bundle, now=NOW)
    origins = {r[0] for r in conn.execute("SELECT origin FROM findings")}
    assert origins <= {"seed"}, origins
    collect(conn, client, bundle, only={"ghsa"}, force=True, now=NOW)  # caught up: live from now on
    assert "ghsa" not in seeding()
    assert result.origin == "live"


def test_package_names_do_not_match_by_alias() -> None:
    """spring-data-mongodb is not MongoDB, mcp-gitlab is not GitLab: packages match by purl only."""
    from waldo.config.schema import WatchItem
    from waldo.core.models import Affected, Event
    from waldo.match import CompiledItem, match_events

    def item(wid: str, alias: str, vendors: list[str], purl: list[str] | None = None) -> CompiledItem:
        match = {"aliases": [alias], "vendors": vendors, "purl": purl or []}
        return CompiledItem(
            WatchItem.model_validate({"id": wid, "name": wid, "category": "service", "match": match})
        )

    def ghsa(name: str, purl_: str) -> Event:
        return Event(source_id="ghsa", guid="GHSA-x", kind="vuln", title=f"Bug in {name}", ids=["GHSA-x"],
                     purls=[purl_], affected=[Affected(package=name, purl=purl_)])  # fmt: skip

    mongo = item("mongodb", r"\bmongodb\b", ["MongoDB"])
    gitlab = item("gitlab", r"\bgitlab\b", ["GitLab"])
    spring = ghsa(
        "org.springframework.data:spring-data-mongodb",
        "pkg:maven/org.springframework.data/spring-data-mongodb",
    )
    mcp = ghsa("@zereight/mcp-gitlab", "pkg:npm/%40zereight/mcp-gitlab")
    assert match_events([spring], [mongo]) == []
    assert match_events([mcp], [gitlab]) == []
    keycloak = item("keycloak", r"\bkeycloak\b", [], ["pkg:maven/org.keycloak/keycloak-services"])
    real = ghsa("org.keycloak:keycloak-services", "pkg:maven/org.keycloak/keycloak-services")
    assert [(h.watch_id, h.how) for h in match_events([real], [keycloak])] == [("keycloak", "purl")]


def test_matcher_version_forces_a_rematch(config_dir: Path) -> None:
    from waldo import match

    bundle = load_config(config_dir, env=ENV).bundle
    assert bundle is not None
    before = match.watchlist_hash(bundle.watchlist)
    match.MATCHER_VERSION += 1
    try:
        assert match.watchlist_hash(bundle.watchlist) != before
    finally:
        match.MATCHER_VERSION -= 1
