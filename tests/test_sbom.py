"""SBOMs: CycloneDX in, installed versions and OSV advisories out (ADR-047)."""

from __future__ import annotations

import dataclasses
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
from waldo import sbom
from waldo.config.loader import ConfigBundle, load_config
from waldo.reports import suggest
from waldo.store import connect, migrate
from waldo.versions import installed

NOW = datetime(2026, 12, 11, 10, tzinfo=UTC)
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
KC = "pkg:maven/org.keycloak/keycloak-services@26.0.5"


def bom(*components: dict[str, Any], timestamp: str = "2026-12-10T08:00:00Z") -> str:
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"timestamp": timestamp, "component": {"name": "/opt/keycloak", "type": "file"}},
        "components": list(components),
    })  # fmt: skip


KEYCLOAK = {"type": "library", "name": "keycloak-services", "version": "26.0.5", "purl": KC}
NESTED = {"type": "library", "name": "nested", "version": "1.0", "purl": "pkg:npm/nested"}
LOG = {"type": "library", "name": "log4j-core", "version": "2.14.1", "purl": LOG4J, "components": [NESTED]}


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "s.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "escalation:\n",
               "sbom:\n  channels: [tg-security:critical]\n\nescalation:\n")  # fmt: skip
    (config_dir / "sbom").mkdir()
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def test_parse_walks_nested_components_and_adds_versions() -> None:
    doc = sbom.parse(bom(KEYCLOAK, LOG, {"type": "file", "name": "x", "version": "1"}).encode())
    assert doc.subject == "/opt/keycloak" and doc.generated_at == "2026-12-10T08:00:00Z"
    assert [(c.name, c.purl) for c in doc.components] == [
        ("keycloak-services", KC), ("log4j-core", LOG4J), ("nested", "pkg:npm/nested@1.0"),
    ]  # fmt: skip
    with pytest.raises(sbom.SbomError, match="CycloneDX"):
        sbom.parse(b'{"spdxVersion": "SPDX-2.3"}')
    with pytest.raises(sbom.SbomError, match="not JSON"):
        sbom.parse(b"<xml/>")


def test_versioned_purl_keeps_qualifiers() -> None:
    assert (
        sbom.versioned_purl("pkg:deb/ubuntu/curl?arch=amd64", "8.5.0")
        == "pkg:deb/ubuntu/curl@8.5.0?arch=amd64"
    )
    assert sbom.versioned_purl(LOG4J, "9") == LOG4J
    assert sbom.versioned_purl("", "1") == ""


def osv(vulns: dict[str, list[str]], apis: FakeApis, asked: list[str]) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            purls = [q["package"]["purl"] for q in json.loads(request.content)["queries"]]
            asked.extend(purls)
            results = [{"vulns": [{"id": v} for v in vulns[p]]} if vulns.get(p) else {} for p in purls]
            return httpx.Response(200, json={"results": results})
        if request.url.path.startswith("/v1/vulns/"):
            vid = request.url.path.rsplit("/", 1)[1]
            return httpx.Response(200, json={
                "id": vid, "aliases": ["CVE-2021-44228"] if vid.startswith("GHSA") else [],
                "summary": "Remote code execution in Log4j", "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                              "ranges": [{"events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}],
            })  # fmt: skip
        return apis(request)

    return handler


def kev(conn: sqlite3.Connection, cve: str) -> None:
    conn.execute("INSERT INTO threats (key, title, first_seen, last_changed, fingerprint, kev)"
                 " VALUES (?, 't', 'x', 'x', 'f', 1)", (cve,))  # fmt: skip
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES (?, ?)", (cve, cve))


def test_run_maps_items_asks_osv_and_alerts_once(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    folder = sbom.sbom_dir(bundle, bundle.rules.sbom)  # type: ignore[arg-type]
    (folder / "keycloak.cdx.json").write_text(bom(KEYCLOAK, LOG))
    kev(conn, "CVE-2021-44228")
    apis, asked = FakeApis(), []  # type: ignore[var-annotated]
    vulns = {LOG4J: ["GHSA-jfh8-c2jp-5v3q"]}
    with httpx.Client(transport=httpx.MockTransport(osv(vulns, apis, asked))) as client:
        first = sbom.run_sbom(conn, client, bundle, NOW, sleep=lambda _: None)
        assert first is not None and (first.read, first.components, first.alerts) == (1, 3, [])  # history
        assert sorted(asked) == sorted([KC, LOG4J, "pkg:npm/nested@1.0"])
        # keycloak-services is the keycloak item: its version now counts (ADR-039)
        item = next(i for i in bundle.watchlist.items if i.id == "keycloak")
        assert [(v.package, v.version, v.hosts) for v in installed(conn, item)] == [
            ("keycloak-services", "26.0.5", 1)]  # fmt: skip
        findings = sbom.sbom_findings(conn, NOW)
        assert [(f.name, f.cve, f.signals, f.fixed, f.severity) for f in findings] == [
            ("log4j-core", "CVE-2021-44228", ["kev"], "2.15.0", "CRITICAL")]  # fmt: skip
        # nothing changed: the document is skipped, OSV is not asked again within a day
        asked.clear()
        again = sbom.run_sbom(conn, client, bundle, NOW + timedelta(hours=7), sleep=lambda _: None)
        assert again is not None and again.unchanged == 1 and asked == []
        # a new image with the same trouble: one message for the new component
        other = dict(LOG, purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0", version="2.14.0")
        (folder / "n8n.json").write_text(bom(other))
        vulns[other["purl"]] = ["GHSA-jfh8-c2jp-5v3q"]
        later = sbom.run_sbom(conn, client, bundle, NOW + timedelta(hours=14), sleep=lambda _: None)
    assert later is not None and len(later.alerts) == 1
    text = apis.to("api.telegram.org")[0]["text"]
    assert text.startswith("📦 <b>log4j-core 2.14.0: CVE-2021-44228</b> – in CISA KEV")
    assert "Fix: update to 2.15.0 or later" in text and "In: n8n" in text
    # the component is not in the watchlist: a suggestion with its purl
    tips = [t for t in suggest(conn, bundle, NOW) if t.angle == "sbom"]
    assert [t.key for t in tips] == ["sbom:pkg:maven/org.apache.logging.log4j/log4j-core"]
    assert 'purl: ["pkg:maven/org.apache.logging.log4j/log4j-core"]' in tips[0].yaml()


def test_a_removed_file_is_forgotten_and_old_sboms_are_stale(conn: sqlite3.Connection,
                                                             bundle: ConfigBundle) -> None:  # fmt: skip
    rules = bundle.rules.sbom
    assert rules is not None
    folder = sbom.sbom_dir(bundle, rules)
    (folder / "old.json").write_text(bom(KEYCLOAK, timestamp="2026-10-01T00:00:00Z"))
    (folder / "bad.json").write_text("{}")
    with httpx.Client(transport=httpx.MockTransport(osv({}, FakeApis(), []))) as client:
        report = sbom.run_sbom(conn, client, bundle, NOW, sleep=lambda _: None)
        assert report is not None and report.failed == [("file:bad", "not a CycloneDX document (bomFormat)")]
        info = sbom.summary(conn, rules, NOW)
        assert info.stale == ["file:old"] and info.failed == [
            ("file:bad", "not a CycloneDX document (bomFormat)")
        ]
        (folder / "old.json").unlink()
        sbom.run_sbom(conn, client, bundle, NOW, force=True, sleep=lambda _: None)
    assert conn.execute("SELECT count(*) FROM sbom_components").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM sbom_item_versions").fetchone()[0] == 0


def test_images_without_syft_fail_clearly(conn: sqlite3.Connection, bundle: ConfigBundle,
                                          monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    assert bundle.rules.sbom is not None
    rules = bundle.rules.model_copy(
        update={"sbom": bundle.rules.sbom.model_copy(update={"images": ["n8nio/n8n:1.80.0"]})}
    )
    bundle = dataclasses.replace(bundle, rules=rules)
    monkeypatch.setattr(sbom, "syft_path", lambda: None)
    with httpx.Client(transport=httpx.MockTransport(osv({}, FakeApis(), []))) as client:
        report = sbom.run_sbom(conn, client, bundle, NOW, sleep=lambda _: None)
    assert report is not None and report.failed == [
        ("image:n8nio/n8n:1.80.0", "syft is not installed (brew install syft)")
    ]
    with pytest.raises(sbom.SbomError):
        sbom.scan_image("--output=/etc/x", "/usr/bin/syft")


def test_ssh_reads_one_file_and_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    from waldo.config.schema import SbomSsh

    calls: list[list[str]] = []

    def run(args: list[str], **_: Any) -> Any:
        calls.append(args)
        return type("Done", (), {"returncode": 0, "stdout": bom(KEYCLOAK).encode(), "stderr": b""})()

    monkeypatch.setattr(sbom.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sbom.subprocess, "run", run)
    raw = sbom.read_ssh(SbomSsh(name="kc", host="waldo-kc", path="/var/lib/waldo-sbom/keycloak.json"))
    assert sbom.parse(raw).components[0].name == "keycloak-services"
    assert calls == [["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "waldo-kc",
                      "cat", "--", "/var/lib/waldo-sbom/keycloak.json"]]  # fmt: skip
    for bad in ({"host": "-oProxyCommand=x"}, {"path": "/tmp/x.json;id"}, {"path": "rel.json"}):
        with pytest.raises(ValueError):
            SbomSsh.model_validate({"name": "kc", "host": "h", "path": "/a.json"} | bad)
