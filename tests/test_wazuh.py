"""Wazuh fleet (ADR-034): indexer reading, the fleet tables, alerts, digests and suggestions."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from conftest import replace_in
from test_notify import ENV, FakeApis
from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import FleetRules, Source
from waldo.config.schema import Source as SourceConfig
from waldo.fleet import (
    digest_text,
    fleet_cves,
    fleet_focus,
    queue_alerts,
    run_fleet,
    store_fleet,
    suggestions,
)
from waldo.sources.base import FleetPackageStat, FleetSnapshot, SourceState
from waldo.sources.wazuh import FIELDS, VULNS, WazuhError, WazuhSource, read_stats, scroll, to_vuln
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)  # Monday 12:00 Kyiv
FLEET_ENV = ENV | {"TG_TOPIC_ENVIRONMENT": "15", "DISCORD_CHANNEL_ENVIRONMENT": "558"}


def vuln_doc(agent: str, name: str, cve: str, package: str, version: str, **extra: Any) -> dict[str, Any]:
    """A document as Wazuh 4.14 stores it in wazuh-states-vulnerabilities-*."""
    return {
        "agent": {"id": agent, "name": name, "type": "Wazuh", "version": "v4.14.1"},
        "host": {"os": {"full": "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "name": "Ubuntu",
                        "platform": "ubuntu"}},
        "package": {"name": package, "version": version, "type": "deb", "architecture": "amd64"},
        "vulnerability": {
            "id": cve, "severity": extra.get("severity", "High"), "category": "Packages",
            "score": {"base": extra.get("score", 7.5), "version": "3.1"},
            "scanner": {"vendor": "Wazuh", "source": "Canonical Security Tracker",
                        "condition": extra.get("condition", f"Package less than {version}-fix")},
            "detected_at": "2026-12-01T10:00:00.000Z", "under_evaluation": False,
        },
        "wazuh": {"cluster": {"name": "wazuh"}, "schema": {"version": "1.0.0"}},
    }  # fmt: skip


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def fleet_bundle(config_dir: Path) -> ConfigBundle:
    refs = "channels: [tg-security:environment, discord-environment]"
    replace_in(config_dir / "rules.yaml", f"# fleet:\n#   {refs}", f"fleet:\n  {refs}")
    replace_in(
        config_dir / "sources.yaml", "    role: fleet\n    active: false", "    role: fleet\n    active: true"
    )
    result = load_config(
        config_dir, env=FLEET_ENV | {"WAZUH_INDEXER_USER": "waldo", "WAZUH_INDEXER_PASSWORD": "pw"}
    )
    assert result.bundle is not None, result.issues
    assert result.bundle.rules.fleet is not None
    return result.bundle


def add_threat(conn: sqlite3.Connection, cve: str, *, kev: bool = False, maturity: str = "none",
               epss: float | None = None) -> None:  # fmt: skip
    conn.execute(
        "INSERT INTO threats (key, title, kev, exploit_maturity, epss, first_seen, last_changed, fingerprint)"
        " VALUES (?, ?, ?, ?, ?, '2026-12-01', '2026-12-01', 'x')",
        (cve, f"Bug {cve}", int(kev), maturity, epss),
    )
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES (?, ?)", (cve, cve))


PACKAGE_STATS = [
    FleetPackageStat("openssl", "deb", 2, 1, 9.8),
    FleetPackageStat("sudo", "deb", 2, 1, 7.5),
    FleetPackageStat("libxml2", "deb", 1, 1, 7.5),
]


def fleet(conn: sqlite3.Connection) -> None:
    docs = [
        vuln_doc("001", "web-01", "CVE-2026-1000", "openssl", "3.0.2-0ubuntu1.18", score=9.8),
        vuln_doc("002", "web-02", "CVE-2026-1000", "openssl", "3.0.2-0ubuntu1.18", score=9.8),
        vuln_doc("002", "web-02", "CVE-2026-2000", "sudo", "1.9.9-1ubuntu2.4"),
        vuln_doc("003", "db-01", "CVE-2026-2000", "sudo", "1.9.9-1ubuntu2.4"),
        vuln_doc("003", "db-01", "CVE-2026-3000", "libxml2", "2.9.13", condition=""),
        vuln_doc("003", "db-01", "GHSA-xxxx-yyyy-zzzz", "x", "1"),  # no CVE: skipped
    ]
    vulns = [v for d in docs if (v := to_vuln(d))]
    store_fleet(conn, FleetSnapshot(vulns, PACKAGE_STATS, agents=3, cves=3, detections=5))


# ---------------------------------------------------------------- the indexer


def test_documents_map_to_fleet_rows() -> None:
    doc = vuln_doc(
        "001", "web-01", "CVE-2026-1000", "openssl", "3.0.2", condition="Package less than 3.0.2-1"
    )
    v = to_vuln(doc)
    assert v is not None
    assert (v.agent_name, v.cve, v.package, v.fixed_in, v.score) == (
        "web-01",
        "CVE-2026-1000",
        "openssl",
        "3.0.2-1",
        7.5,
    )
    assert v.os == "Ubuntu 22.04.5 LTS (Jammy Jellyfish)"
    assert to_vuln(vuln_doc("001", "x", "CVE-2026-0001", "p", "1", condition="")) is not None  # no fix known
    assert to_vuln({"agent": {"id": "1"}}) is None


def test_scroll_reads_every_page_and_clears() -> None:
    calls: list[tuple[str, str, dict[str, Any]]] = []
    pages = [
        [vuln_doc("001", "a", "CVE-2026-0001", "p", "1")] * 2,
        [vuln_doc("002", "b", "CVE-2026-0002", "q", "1")],
        [],
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        calls.append((request.method, request.url.path, body))
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        hits = pages.pop(0)
        return httpx.Response(
            200, json={"_scroll_id": "S1", "hits": {"hits": [{"_source": h} for h in hits]}}
        )

    query: dict[str, Any] = {"match_all": {}}
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        docs = list(scroll(client, "https://idx:9200", VULNS, query, 1000))
    assert len(docs) == 3
    assert calls[0][:2] == ("POST", f"/{VULNS}/_search")
    assert calls[0][2] == {"size": 5000, "query": query, "_source": FIELDS}  # only the fields used
    assert calls[1] == ("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": "S1"})
    assert calls[-1] == ("DELETE", "/_search/scroll", {"scroll_id": "S1"})


def test_errors_name_the_problem_not_the_credentials() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "missing" in request.url.path:
            return httpx.Response(404)
        if "bad" in request.url.path:
            reason = "Text fields are not optimised for operations that require per-document field data"
            return httpx.Response(400, json={"error": {"root_cause": [{"reason": reason}]}})
        return httpx.Response(403)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert list(scroll(client, "https://idx:9200", "missing-*", {}, 10)) == []  # no agent reported yet
        with pytest.raises(WazuhError, match="HTTP 403 – check the indexer user"):
            list(scroll(client, "https://idx:9200", VULNS, {}, 10))
        with pytest.raises(WazuhError, match="HTTP 400: Text fields are not optimised"):
            list(scroll(client, "https://idx:9200", "bad-*", {}, 10))


STATS = {
    "hits": {"total": {"value": 1035401, "relation": "eq"}, "hits": []},
    "aggregations": {
        "agents": {"value": 212},
        "cves": {"value": 18734},
        "packages": {"buckets": [
            {"key": "Microsoft Edge", "doc_count": 90000, "hosts": {"value": 180}, "cves": {"value": 500},
             "worst": {"value": 9.6}, "type": {"buckets": [{"key": "win", "doc_count": 90000}]}},
            {"key": "openssl", "doc_count": 400, "hosts": {"value": 40}, "cves": {"value": 10},
             "worst": {"value": None}, "type": {"buckets": []}},
        ]},
    },
}  # fmt: skip


def test_the_indexer_counts_the_fleet() -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=STATS)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        agents, cves, detections, packages = read_stats(client, "https://idx:9200")
    assert (agents, cves, detections) == (212, 18734, 1035401)
    assert packages == [
        FleetPackageStat("Microsoft Edge", "win", 180, 500, 9.6),
        FleetPackageStat("openssl", None, 40, 10, None),
    ]
    assert sent[0]["size"] == 0 and sent[0]["aggs"]["packages"]["terms"]["order"] == {"hosts": "desc"}


def test_fetch_reads_only_the_focus(monkeypatch: pytest.MonkeyPatch) -> None:
    searches: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        if request.method == "DELETE":
            return httpx.Response(200, json={})
        if "inventory-" in request.url.path:
            return httpx.Response(403)  # role without the optional index
        if body.get("size") == 0:
            return httpx.Response(200, json=STATS)
        if "query" in body:
            searches.append(body["query"])
            cve = body["query"]["bool"]["filter"][0]["terms"]["vulnerability.id"][0]
            hit = {"_source": vuln_doc("001", "web-01", cve, "openssl", "3.0.2")}
            return httpx.Response(200, json={"_scroll_id": "S", "hits": {"hits": [hit]}})
        return httpx.Response(200, json={"_scroll_id": "S", "hits": {"hits": []}})

    config = SourceConfig.model_validate({
        "id": "wazuh", "type": "wazuh", "tier": "A", "kind": "fleet", "role": "fleet",
        "urls": ["https://idx:9200"], "auth": {"user": "waldo", "password": "pw"},
    })  # fmt: skip
    source = WazuhSource(config)
    monkeypatch.setattr(
        WazuhSource, "_client", lambda self: httpx.Client(transport=httpx.MockTransport(handler))
    )
    source.focus = [f"CVE-2026-{i:05d}" for i in range(15_000)]
    result = source.fetch(httpx.Client(), SourceState())
    assert result.fleet is not None
    assert len(searches) == 2  # 15 000 CVEs in two terms queries of at most 10 000
    assert len(searches[0]["bool"]["filter"][0]["terms"]["vulnerability.id"]) == 10_000
    assert [v.cve for v in result.fleet.vulns] == ["CVE-2026-00000", "CVE-2026-10000"]
    assert result.notes == [
        "212 agents, 18734 CVEs, 1035401 detections",
        "2 detections of 2 CVEs with a signal (of 15000 watched)",
        "running kernels unknown (no read access to wazuh-states-inventory-system-*):"
        " every installed kernel counts",
        "installed versions unknown (no read access to wazuh-states-inventory-packages-*)",
    ]
    source.focus = []
    assert source.fetch(httpx.Client(), SourceState()).fleet.vulns == []  # type: ignore[union-attr]


def test_focus_is_waldos_signals(conn: sqlite3.Connection) -> None:
    add_threat(conn, "CVE-2026-1000", kev=True)
    add_threat(conn, "CVE-2026-2000", maturity="poc")
    add_threat(conn, "CVE-2026-4000")  # no signal
    conn.execute("INSERT INTO epss_scores (cve, epss, percentile) VALUES ('CVE-2026-3000', 0.4, 0.99)")
    conn.execute("INSERT INTO epss_scores (cve, epss, percentile) VALUES ('CVE-2026-5000', 0.01, 0.5)")
    assert sorted(fleet_focus(conn, None)) == ["CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000"]


def test_wazuh_source_only_with_fleet_role() -> None:
    base = {"id": "wz", "type": "wazuh", "tier": "A", "urls": ["https://idx:9200"]}
    Source.model_validate(base | {"kind": "fleet", "role": "fleet"})
    with pytest.raises(ValidationError, match="kind: fleet and role: fleet"):
        Source.model_validate(base | {"kind": "vuln"})
    with pytest.raises(ValidationError, match="kind: fleet and role: fleet"):
        Source.model_validate(base | {"type": "rss", "kind": "fleet", "role": "fleet"})


# ---------------------------------------------------------------- analysis


def test_signals_join_waldo_threats_and_epss(conn: sqlite3.Connection) -> None:
    fleet(conn)
    add_threat(conn, "CVE-2026-1000", kev=True)
    add_threat(conn, "CVE-2026-2000", maturity="poc")
    conn.execute("INSERT INTO epss_scores (cve, epss, percentile) VALUES ('CVE-2026-3000', 0.4, 0.99)")
    rules = FleetRules(channels=["x"])
    items = fleet_cves(conn, rules)
    assert [(i.cve, i.signals, len(i.hosts)) for i in items] == [
        ("CVE-2026-1000", ["kev"], 2),
        ("CVE-2026-2000", ["poc"], 2),
        ("CVE-2026-3000", ["epss"], 1),
    ]
    assert items[0].fixed_in == ["3.0.2-0ubuntu1.18-fix"] and items[0].hosts == ["web-01", "web-02"]
    assert items[2].fixed_in == []


def test_first_snapshot_is_history_then_alerts_once(conn: sqlite3.Connection) -> None:
    rules = FleetRules(channels=["x"])
    fleet(conn)
    add_threat(conn, "CVE-2026-1000", kev=True)
    assert queue_alerts(conn, rules, NOW) == 0  # seed
    assert [tuple(r) for r in conn.execute("SELECT status FROM fleet_alerts")] == [("seed",)]
    conn.execute("UPDATE threats SET exploit_maturity = 'weaponized' WHERE key = 'CVE-2026-1000'")
    add_threat(conn, "CVE-2026-2000", maturity="poc")  # poc is not in alert_on by default
    assert queue_alerts(conn, rules, NOW) == 1
    assert queue_alerts(conn, rules, NOW) == 0  # once per CVE and signal
    # a CVE with several new signals gets one message naming them all
    add_threat(conn, "CVE-2026-3000", kev=True, maturity="exploited")
    assert queue_alerts(conn, rules, NOW) == 1
    rows = conn.execute("SELECT signal, status FROM fleet_alerts WHERE cve = 'CVE-2026-3000'").fetchall()
    assert sorted(tuple(r) for r in rows) == [("exploited", "merged"), ("kev", "pending")]
    assert [tuple(r) for r in conn.execute("SELECT signal FROM fleet_alerts WHERE status = 'pending'")] == [
        ("weaponized",),
        ("kev",),
    ]


def test_suggestions_skip_watched_packages(conn: sqlite3.Connection, fleet_bundle: ConfigBundle) -> None:
    fleet(conn)
    tips = suggestions(conn, fleet_bundle, 1)
    # openssl is covered by the example watchlist (openssh-openssl); sudo and libxml2 are not
    assert [(t.package, t.hosts) for t in tips] == [("sudo", 2), ("libxml2", 1)]
    assert tips[0].yaml().splitlines()[1:3] == ["- id: sudo", '  name: "sudo"']
    assert [t.package for t in suggestions(conn, fleet_bundle, 2)] == ["sudo"]


# ---------------------------------------------------------------- messages and delivery


def test_digest_text(conn: sqlite3.Connection, fleet_bundle: ConfigBundle) -> None:
    fleet(conn)
    add_threat(conn, "CVE-2026-1000", kev=True)
    assert fleet_bundle.rules.fleet is not None
    daily = digest_text(conn, fleet_bundle, fleet_bundle.rules.fleet, weekly=False, today=date(2026, 12, 7))
    assert daily.startswith("<b>🛡 Fleet digest | Mon 7 Dec</b>\n3 agents | 3 CVEs | 5 detections | 1 with")
    assert "CVE-2026-1000</a> openssl 3.0.2-0ubuntu1.18 – 2 hosts | in CISA KEV | CVSS 9.8" in daily
    assert "• openssl – 2 hosts, 1 CVE, max CVSS 9.8" in daily
    assert "Not in your watchlist" not in daily
    weekly = digest_text(conn, fleet_bundle, fleet_bundle.rules.fleet, weekly=True, today=date(2026, 12, 7))
    assert weekly.startswith("<b>🛡 Weekly fleet report") and "💡 Not in your watchlist yet" in weekly


def test_run_fleet_sends_alerts_and_digests(conn: sqlite3.Connection, fleet_bundle: ConfigBundle) -> None:
    apis = FakeApis()
    fleet(conn)
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        first = run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None)
        assert first.digests == [] and apis.requests == []  # first data: seed, schedule starts now
        assert run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None, force="weekly").digests == [
            "weekly"
        ]
        apis.requests.clear()
        add_threat(conn, "CVE-2026-1000", kev=True)
        report = run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None)
        assert report.alerts == 1 and report.digests == []  # this slot is done
        tg = apis.to("api.telegram.org")
        assert tg[0]["message_thread_id"] == 15
        text = tg[0]["text"]
        assert text.startswith(
            '🔥 <b>In CISA KEV</b> | <a href="https://nvd.nist.gov/vuln/detail/CVE-2026-1000">CVE-2026-1000</a>\n'
        )
        assert "📦 openssl 3.0.2-0ubuntu1.18 | 2 hosts\n🖥 web-01, web-02" in text
        assert ">CISA KEV</a>" in text.split("🔎 Source: ")[1]
        assert "✅ Fixed in: 3.0.2-0ubuntu1.18-fix" in text
        discord = apis.to("discord.com")[0]["embeds"][0]
        assert discord["title"] == "🔥 In CISA KEV | CVE-2026-1000"
        assert discord["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-1000"
        assert run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None).alerts == 0


def test_hidden_host_names(conn: sqlite3.Connection, fleet_bundle: ConfigBundle) -> None:
    from waldo.fleet import alert_text

    fleet(conn)
    add_threat(conn, "CVE-2026-1000", kev=True)
    rules = FleetRules(channels=["x"], show_hosts=False)
    text = alert_text(fleet_cves(conn, rules)[0], "kev", rules)
    assert "2 hosts" in text and "web-01" not in text


def test_headline_drops_kernel_preamble() -> None:
    from waldo.fleet import headline

    kernel = (
        "In the Linux kernel, the following vulnerability has been resolved:\n\n"
        "tcp: fix race in established ehash lookups\n\nTCP established ehash lookups are " + "x " * 200
    )
    assert headline(kernel) == "tcp: fix race in established ehash lookups"
    long = "A flaw in the parser lets a remote attacker " + "overflow the buffer " * 20
    cut = headline(long)
    assert len(cut) <= 140 and cut.endswith("…") and not cut.endswith(" …")
    assert headline("First sentence. Second one.") == "First sentence."
    assert headline(None) == ""


def test_several_alerts_go_out_together(conn: sqlite3.Connection, fleet_bundle: ConfigBundle) -> None:
    from waldo.fleet import run_fleet

    apis = FakeApis()
    fleet(conn)
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None)
        apis.requests.clear()
        add_threat(conn, "CVE-2026-1000", kev=True)
        add_threat(conn, "CVE-2026-2000", kev=True)
        report = run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None)
    assert report.alerts == 2
    tg = apis.to("api.telegram.org")
    assert len(tg) == 1 and tg[0]["text"].startswith("🚨 <b>2 new signals on your hosts</b>")
    assert "CVE-2026-1000" in tg[0]["text"] and "CVE-2026-2000" in tg[0]["text"]


def test_signals_from_a_new_sources_history_are_silent(
    conn: sqlite3.Connection, fleet_bundle: ConfigBundle
) -> None:
    from waldo.fleet import run_fleet

    apis = FakeApis()
    fleet(conn)
    with httpx.Client(transport=httpx.MockTransport(apis)) as client:
        run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None)
        apis.requests.clear()
        add_threat(conn, "CVE-2026-1000", kev=True)
        conn.execute("INSERT INTO meta (key, value) VALUES ('fleet.quiet_sources', '[\"circl-sightings\"]')")
        assert run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None).alerts == 0
        assert apis.requests == []
        assert (
            conn.execute("SELECT status FROM fleet_alerts WHERE cve = 'CVE-2026-1000'").fetchone()[0]
            == "seed"
        )
        assert conn.execute("SELECT 1 FROM meta WHERE key = 'fleet.quiet_sources'").fetchone() is None
        add_threat(conn, "CVE-2026-2000", kev=True)  # the next one is news again
        assert run_fleet(conn, client, fleet_bundle, NOW, sleep=lambda _: None).alerts == 1


def test_tls_relaxes_only_the_strict_check(tmp_path: Path) -> None:
    import ssl
    import subprocess

    from waldo.sources.wazuh import tls_context

    ca = tmp_path / "ca.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k"),
         "-out", str(ca), "-days", "1", "-subj", "/CN=test"],
        check=True, capture_output=True,
    )  # fmt: skip
    context = tls_context(str(ca), True)
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT  # Wazuh's CA has no keyUsage
    assert tls_context(str(ca), False) is False and tls_context(None, True) is True


def test_labels_from_real_wazuh_names() -> None:
    from waldo.fleet import fixed_label, package_label, signal_text

    assert package_label("Microsoft Windows 11 Pro 10.0.22631.6199", "10.0.22631.6199") == (
        "Microsoft Windows 11 Pro 10.0.22631.6199"
    )
    assert package_label("macOS ", "26.0.1.25A362") == "macOS 26.0.1.25A362"
    assert package_label("openssl", "") == "openssl"
    assert fixed_label("0:5.15.0-1108") == "5.15.0-1108" and fixed_label("1:2.25.1") == "1:2.25.1"
    assert signal_text(["kev", "exploited", "epss"]) == "in CISA KEV, high EPSS"
    assert signal_text(["exploited"]) == "exploited in the wild"


def test_installed_but_not_running_kernels() -> None:
    from waldo.sources.wazuh import inactive_kernel

    running = "5.15.0-1019-aws"
    assert inactive_kernel("linux-image-5.15.0-1011-aws", "5.15.0-1011.14", running)
    assert not inactive_kernel("linux-image-5.15.0-1019-aws", "5.15.0-1019.23", running)
    assert inactive_kernel("linux-modules-extra-5.15.0-1011-aws", "5.15.0-1011.14", running)
    assert inactive_kernel("linux-image-unsigned-5.4.0-1024-aws", "5.4.0-1024.24", running)
    assert not inactive_kernel("linux-aws", "5.15.0.1084.91", running)  # meta-package: kept
    assert not inactive_kernel("linux-image-generic", "5.15.0.208", running)
    assert not inactive_kernel("linux-image-5.15.0-1011-aws", "5.15.0-1011.14", None)  # unknown: kept
    assert inactive_kernel("kernel-core", "5.14.0-362.el9", "5.14.0-427.el9.x86_64")
    assert not inactive_kernel("kernel-core", "5.14.0-427.el9", "5.14.0-427.el9.x86_64")
    assert not inactive_kernel("openssl", "3.0.2", running)


def test_inactive_kernels_are_left_out(conn: sqlite3.Connection) -> None:
    old = to_vuln(vuln_doc("001", "web-01", "CVE-2026-7000", "linux-image-5.4.0-1024-aws", "5.4.0-1024.24"))
    live = to_vuln(
        vuln_doc("002", "web-02", "CVE-2026-7000", "linux-image-5.15.0-1019-aws", "5.15.0-1019.23")
    )
    only_old = to_vuln(
        vuln_doc("001", "web-01", "CVE-2026-7001", "linux-image-5.4.0-1024-aws", "5.4.0-1024.24")
    )
    assert old and live and only_old
    old.inactive_kernel = only_old.inactive_kernel = True
    snap = FleetSnapshot([old, live, only_old], [], agents=2, cves=2, detections=3, kernels_known=True)
    store_fleet(conn, snap)
    add_threat(conn, "CVE-2026-7000", kev=True)
    add_threat(conn, "CVE-2026-7001", kev=True)
    items = fleet_cves(conn, FleetRules(channels=["x"]))
    assert [(i.cve, i.hosts) for i in items] == [("CVE-2026-7000", ["web-02"])]
    assert (
        json.loads(conn.execute("SELECT value FROM meta WHERE key = 'fleet.stats'").fetchone()[0])[
            "inactive_kernel"
        ]
        == 2
    )


def test_kernels_from_inventory_or_none() -> None:
    from waldo.sources.wazuh import read_kernels

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(200, json={})
        if request.url.path.endswith("/_search/scroll"):
            return httpx.Response(200, json={"_scroll_id": "S", "hits": {"hits": []}})
        docs = [{"agent": {"id": "001"}, "host": {"os": {"kernel": {"release": "5.15.0-1019-aws"}}}},
                {"agent": {"id": "002"}, "host": {"os": {"kernel": {}}}}]  # fmt: skip
        return httpx.Response(200, json={"_scroll_id": "S", "hits": {"hits": [{"_source": d} for d in docs]}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert read_kernels(client, "https://idx:9200") == {"001": "5.15.0-1019-aws"}
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(403))) as client:
        assert read_kernels(client, "https://idx:9200") is None


def test_fleet_overdue_counts_from_first_seen(conn: sqlite3.Connection, fleet_bundle: ConfigBundle,
                                              monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    from waldo import reports
    from waldo.fleet import overdue_fleet

    fleet(conn)  # first seen now
    add_threat(conn, "CVE-2026-1000", kev=True)  # CVSS 9.8: CRITICAL, SLA 72h
    add_threat(conn, "CVE-2026-2000", maturity="poc")  # CVSS 7.5: HIGH, SLA 7d
    monkeypatch.setattr(reports, "kev_due", lambda conn, key: None)
    now = datetime.now(UTC)
    assert overdue_fleet(conn, fleet_bundle, now) == []
    soon = overdue_fleet(conn, fleet_bundle, now + timedelta(days=5))
    assert [(o.item.cve, o.days) for o in soon] == [("CVE-2026-1000", 2)]
    monkeypatch.setattr(reports, "kev_due", lambda conn, key: date(2026, 1, 1))  # CISA's date long gone
    assert overdue_fleet(conn, fleet_bundle, now) == []  # due from the day Waldo saw it, not from January
    assert overdue_fleet(conn, fleet_bundle, now + timedelta(days=1))[0].kev
    store_fleet(conn, FleetSnapshot([], [], agents=0, cves=0, detections=0))  # patched everywhere
    assert conn.execute("SELECT count(*) FROM fleet_first_seen").fetchone()[0] == 0


def test_a_signal_added_later_starts_as_history(conn: sqlite3.Connection) -> None:
    rules = FleetRules(channels=["x"])
    fleet(conn)
    add_threat(conn, "CVE-2026-1000", kev=True)
    assert queue_alerts(conn, rules, NOW) == 0  # seed
    # the attack feed loads later: CVE-2026-1000 is attacked now, CVE-2026-2000 is new and KEV
    attacked(conn, "CVE-2026-1000")
    add_threat(conn, "CVE-2026-2000", kev=True)
    assert queue_alerts(conn, rules, NOW) == 1  # the KEV one; attacked is history the first time
    rows = conn.execute("SELECT cve, signal, status FROM fleet_alerts WHERE signal = 'attacked'").fetchall()
    assert [tuple(r) for r in rows] == [("CVE-2026-1000", "attacked", "seed")]
    attacked(conn, "CVE-2026-2000")
    assert queue_alerts(conn, rules, NOW) == 1  # from now on attacked alerts as usual


def attacked(conn: sqlite3.Connection, cve: str) -> None:
    conn.execute(
        "INSERT INTO attack_signals (cve, attacks, sources, last_seen, status, url, fetched_at)"
        " VALUES (?, 99, 3, ?, 'exploited', '', ?)",
        (cve, datetime.now(UTC).isoformat(), NOW.isoformat()),  # the fleet view counts from today
    )


def test_language_packages_keep_their_ecosystem() -> None:
    from waldo.sources.wazuh import read_versions

    page = {"aggregations": {"pv": {"buckets": [
        {"key": {"name": "redis", "version": "3.5.3", "type": "pypi"}, "hosts": {"value": 1}},
        {"key": {"name": "redis-server", "version": "5:7.0.15-1ubuntu0.24.04.6", "type": "deb"},
         "hosts": {"value": 3}},
        {"key": {"name": "@types/node", "version": "25.0.1", "type": "npm"}, "hosts": {"value": 2}},
        {"key": {"name": "nginx", "version": "1.30.7-1~noble", "type": None}, "hosts": {"value": 14}},
    ]}}}  # fmt: skip
    sent: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=page)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        rows = read_versions(client, "https://wazuh")
    assert rows == [("pypi:redis", "3.5.3", 1), ("redis-server", "5:7.0.15-1ubuntu0.24.04.6", 3),
                    ("npm:@types/node", "25.0.1", 2), ("nginx", "1.30.7-1~noble", 14)]  # fmt: skip
    assert "package.type" in json.dumps(sent[0])
