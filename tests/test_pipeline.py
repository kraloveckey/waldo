"""Correlator, matcher and scoring on synthetic and real events."""

import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from waldo.config.loader import ConfigBundle, load_config
from waldo.config.schema import Watchlist
from waldo.core.models import Affected, CvssScore, Event, KevFacts, Level, Reference
from waldo.core.urls import normalize_url
from waldo.correlate import best_cvss, correlate, targets_for
from waldo.match import CompiledItem, match_events, purl_base
from waldo.pipeline import process
from waldo.sources.cvelist import parse_record
from waldo.store import connect, migrate

FIX = Path(__file__).parent / "fixtures"
TYPES = {"cisa-kev": "kev", "cvelist": "cvelist", "vendor": "rss"}
NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env={})
    assert result.bundle is not None
    return result.bundle


def store(conn: sqlite3.Connection, *events: Event) -> None:
    for e in events:
        conn.execute(
            "INSERT OR REPLACE INTO events (id, source_id, kind, title, url, collected_at, ids, content_hash,"
            " payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (e.id, e.source_id, e.kind, e.title, e.url, NOW.isoformat(), json.dumps(e.ids),
             e.content_hash(), e.model_dump_json()),
        )  # fmt: skip


def kev_event(cve: str, vendor: str, product: str, **extra: Any) -> Event:
    return Event(
        source_id="cisa-kev", guid=cve, kind="vuln", title=f"{vendor} {product} vulnerability", ids=[cve],
        vendor=vendor, product=product, kev=KevFacts(date_added=date(2026, 11, 20), **extra),
        references=[Reference(url="https://vendor.example/a/1", type="advisory", source_id="cisa-kev")],
    )  # fmt: skip


def cve_event(cve: str, vendor: str | None, product: str | None, **extra: Any) -> Event:
    return Event(
        source_id="cvelist", guid=cve, kind="vuln", title=extra.pop("title", f"{product} flaw"), ids=[cve],
        affected=[Affected(vendor=vendor, product=product)] if vendor or product else [], **extra,
    )  # fmt: skip


# ---------------------------------------------------------------- correlator


def test_targets_single_and_multi_cve() -> None:
    single = Event(
        source_id="x", guid="1", kind="vuln", title="t", ids=["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"]
    )
    assert targets_for(single) == [("CVE-2026-0001", ["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"])]
    multi = Event(
        source_id="x", guid="2", kind="advisory", title="t", ids=["CVE-2026-0001", "CVE-2026-0002", "FG-IR-1"]
    )
    assert targets_for(multi) == [("CVE-2026-0001", ["CVE-2026-0001"]), ("CVE-2026-0002", ["CVE-2026-0002"])]
    none = Event(source_id="x", guid="3", kind="advisory", title="t", url="https://a.example/x")
    assert targets_for(none)[0][0].startswith("URL-")


def test_kev_and_cvelist_merge_into_one_threat(conn: sqlite3.Connection) -> None:
    store(
        conn,
        kev_event("CVE-2026-1000", "Fortinet", "FortiOS", ransomware=True),
        cve_event("CVE-2026-1000", "Fortinet", "FortiOS", title="FortiOS heap overflow",
                  cvss=[CvssScore(source="cna", version="3.1", score=9.8)]),
    )  # fmt: skip
    changed = correlate(conn, TYPES, NOW)
    assert changed == {"CVE-2026-1000"}
    t = conn.execute("SELECT * FROM threats").fetchone()
    assert t["title"] == "FortiOS heap overflow", "cvelist title beats the KEV catalog name"
    assert (t["cvss"], t["kev"], t["ransomware"], t["exploit_maturity"]) == (9.8, 1, 1, "exploited")
    assert conn.execute("SELECT COUNT(*) FROM event_threats").fetchone()[0] == 2
    assert correlate(conn, TYPES, NOW) == set(), "nothing pending on the second pass"


def test_ghsa_threat_is_renamed_when_cve_appears(conn: sqlite3.Connection) -> None:
    ghsa_only = Event(
        source_id="vendor", guid="g", kind="advisory", title="lib flaw", ids=["GHSA-aaaa-bbbb-cccc"]
    )
    store(conn, ghsa_only)
    correlate(conn, TYPES, NOW)
    assert conn.execute("SELECT key FROM threats").fetchone()[0] == "GHSA-aaaa-bbbb-cccc"
    store(conn, Event(source_id="cvelist", guid="CVE-2026-0007", kind="vuln", title="lib flaw",
                      ids=["CVE-2026-0007", "GHSA-aaaa-bbbb-cccc"]))  # fmt: skip
    correlate(conn, TYPES, NOW)
    keys = [r[0] for r in conn.execute("SELECT key FROM threats")]
    assert keys == ["CVE-2026-0007"]
    assert (
        conn.execute("SELECT COUNT(*) FROM event_threats WHERE threat_key = 'CVE-2026-0007'").fetchone()[0]
        == 2
    )


def test_two_threats_merge_when_linked(conn: sqlite3.Connection) -> None:
    store(conn, Event(source_id="vendor", guid="a", kind="advisory", title="a", ids=["GHSA-aaaa-bbbb-cccc"]))
    store(
        conn, Event(source_id="cvelist", guid="CVE-2026-0008", kind="vuln", title="b", ids=["CVE-2026-0008"])
    )
    correlate(conn, TYPES, NOW)
    store(conn, Event(source_id="vendor", guid="c", kind="advisory", title="c",
                      ids=["CVE-2026-0008", "GHSA-aaaa-bbbb-cccc"]))  # fmt: skip
    correlate(conn, TYPES, NOW)
    assert [r[0] for r in conn.execute("SELECT key FROM threats")] == ["CVE-2026-0008"]
    idents = {r[0] for r in conn.execute("SELECT ident FROM threat_ids")}
    assert idents == {"CVE-2026-0008", "GHSA-aaaa-bbbb-cccc"}


def test_cvss_precedence() -> None:
    scores = [
        CvssScore(source="nvd", version="3.1", score=5.0),
        CvssScore(source="adp:CISA-ADP", version="3.1", score=7.0),
        CvssScore(source="cna", version="4.0", score=9.3),
        CvssScore(source="cna", version="3.1", score=8.8),
    ]
    best = best_cvss(scores)
    assert best is not None and (best.source, best.version, best.score) == ("cna", "3.1", 8.8)


def test_reference_dedup_unwraps_redirects(conn: sqlite3.Connection) -> None:
    wrapped = "https://www.google.com/url?q=https://Vendor.example/a/1&sa=E"
    e1 = kev_event("CVE-2026-0009", "X", "Y")
    e2 = cve_event(
        "CVE-2026-0009", "X", "Y", references=[Reference(url=wrapped, type="advisory", source_id="cvelist")]
    )
    store(conn, e1, e2)
    correlate(conn, TYPES, NOW)
    urls = [r[0] for r in conn.execute("SELECT url FROM refs WHERE threat_key = 'CVE-2026-0009'")]
    assert urls.count("https://vendor.example/a/1") == 1
    assert normalize_url(wrapped) == "https://vendor.example/a/1"


# ---------------------------------------------------------------- matcher


def items(watchlist: Watchlist, *ids: str) -> list[CompiledItem]:
    return [CompiledItem(i) for i in watchlist.items if i.id in ids]


def test_match_layers(bundle: ConfigBundle) -> None:
    wl = bundle.watchlist
    cpe = Event(
        source_id="cvelist",
        guid="1",
        kind="vuln",
        title="t",
        cpes=["cpe:2.3:a:fortinet:fortios:7.4:*:*:*:*:*:*:*"],
    )
    assert [(h.watch_id, h.how) for h in match_events([cpe], items(wl, "fortinet"))] == [("fortinet", "cpe")]
    purl = Event(
        source_id="cvelist",
        guid="2",
        kind="vuln",
        title="t",
        purls=["pkg:maven/org.keycloak/keycloak-services@26.0.1"],
    )
    assert match_events([purl], items(wl, "keycloak"))[0].how == "purl"
    product = cve_event("CVE-2026-0003", "Red Hat", "Red Hat build of Keycloak")
    assert match_events([product], items(wl, "keycloak"))[0].how == "product"
    text = Event(source_id="vendor", guid="4", kind="advisory", title="Critical GitLab patch release 18.6.1")
    hit = match_events([text], items(wl, "gitlab"))[0]
    assert hit.how == "alias" and "GitLab patch" in hit.evidence


def test_structured_record_of_other_vendor_does_not_match_on_text(bundle: ConfigBundle) -> None:
    """Real false positives from 2026-11-20: Ettercap (NTLM) is not Windows, Traefik is not nginx."""
    wl = bundle.watchlist
    ettercap = cve_event("CVE-2026-125405", "Ettercap", "Ettercap",
                         title="Ettercap 0.8.5 Out-of-Bounds Read via HTTP NTLM Auth Parsing")  # fmt: skip
    traefik = cve_event("CVE-2026-85596", "traefik", "traefik",
                        summary="Auth bypass in the Kubernetes Ingress NGINX provider.")  # fmt: skip
    assert match_events([ettercap], items(wl, "windows")) == []
    assert match_events([traefik], items(wl, "nginx")) == []
    # same vendor: text is allowed (KEV "Microsoft / Win32k" mentions Windows only in the text)
    win32k = kev_event("CVE-2026-0005", "Microsoft", "Win32k", ransomware=False)
    win32k = win32k.model_copy(update={"summary": "Microsoft Windows Win32k contains a use-after-free."})
    assert match_events([win32k], items(wl, "windows"))[0].how == "alias"


def test_exclude_cancels_text_match(bundle: ConfigBundle) -> None:
    ui = Event(
        source_id="vendor", guid="5", kind="advisory", title="nginx-ui allows remote command execution"
    )
    assert match_events([ui], items(bundle.watchlist, "nginx")) == []


def test_purl_base() -> None:
    assert (
        purl_base("pkg:Maven/org.keycloak/keycloak-core@26.0?type=jar#x")
        == "pkg:maven/org.keycloak/keycloak-core"
    )


def test_real_cvelist_records_do_not_hit_the_draft_watchlist(bundle: ConfigBundle) -> None:
    """None of the five real fixtures (IBM, httparty, Chevereto, ...) is in our stack."""
    events = [
        parse_record(json.loads(p.read_text()), "cvelist") for p in (FIX / "cvelist").glob("CVE-*.json")
    ]
    compiled = [CompiledItem(i) for i in bundle.watchlist.items]
    for event in events:
        if event is not None:
            assert match_events([event], compiled) == [], event.guid


# ---------------------------------------------------------------- scoring and pipeline


def levels(conn: sqlite3.Connection) -> dict[tuple[str, str], tuple[str, str]]:
    rows = conn.execute("SELECT threat_key, watch_id, level, origin FROM findings").fetchall()
    return {(r[0], r[1]): (Level(r[2]).name, r[3]) for r in rows}


def test_first_run_is_seed_then_live(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    store(conn, kev_event("CVE-2026-0001", "Fortinet", "FortiOS"))
    first = process(conn, bundle, now=NOW)
    assert first.origin == "seed"
    assert levels(conn) == {("CVE-2026-0001", "fortinet"): ("CRITICAL", "seed")}

    store(conn, kev_event("CVE-2026-0002", "Atlassian", "Confluence Data Center"))
    second = process(conn, bundle, now=NOW)
    assert second.origin == "live" and second.findings["new"] == 1
    assert levels(conn)[("CVE-2026-0002", "atlassian")] == ("CRITICAL", "live")


def test_rule_reasons_and_unmatched_drop(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)  # seed an empty database
    store(
        conn,
        cve_event("CVE-2026-0010", "GitLab", "GitLab", title="Remote code execution in GitLab",
                  cvss=[CvssScore(source="cna", version="3.1", score=9.9)]),
        cve_event("CVE-2026-0011", "Acme", "Widget", cvss=[CvssScore(source="cna", version="3.1", score=9)]),
    )  # fmt: skip
    process(conn, bundle, now=NOW)
    found = levels(conn)
    assert found == {("CVE-2026-0010", "gitlab"): ("HIGH", "live")}, "unmatched, unexploited CVE is dropped"
    reasons = json.loads(conn.execute("SELECT reasons FROM findings").fetchone()[0])
    assert "RCE / auth bypass in a self-hosted product" in reasons
    assert "CVSS >= 9 on an internet-facing product" in reasons


def test_escalation_when_cve_lands_in_kev(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    store(
        conn,
        cve_event(
            "CVE-2026-0020", "Fortinet", "FortiOS", cvss=[CvssScore(source="cna", version="3.1", score=7.5)]
        ),
    )
    process(conn, bundle, now=NOW)
    assert levels(conn)[("CVE-2026-0020", "fortinet")][0] == "HIGH"  # crown jewel, CVSS >= 7
    conn.execute("UPDATE findings SET state = 'notified', notified_level = level")
    store(conn, kev_event("CVE-2026-0020", "Fortinet", "FortiOS"))
    result = process(conn, bundle, now=NOW)
    assert result.findings["escalated"] == 1
    row = conn.execute("SELECT level, state FROM findings WHERE threat_key = 'CVE-2026-0020'").fetchone()
    assert (Level(row[0]).name, row[1]) == ("CRITICAL", "updated")


def test_watchlist_change_rematches_with_rematch_origin(
    conn: sqlite3.Connection, bundle: ConfigBundle, config_dir: Path
) -> None:
    store(conn, kev_event("CVE-2026-0030", "Zyxel", "Firewall"))
    process(conn, bundle, now=NOW)
    assert levels(conn)[("CVE-2026-0030", "")] == ("INFO", "seed")
    text = (config_dir / "watchlist.yaml").read_text()
    (config_dir / "watchlist.yaml").write_text(
        text
        + "\n  - id: zyxel\n    name: Zyxel\n    category: network\n    match: { aliases: ['\\bzyxel\\b'] }\n"
    )
    changed = load_config(config_dir, env={}).bundle
    assert changed is not None
    result = process(conn, changed, now=NOW)
    assert result.origin == "rematch"
    found = levels(conn)
    assert found[("CVE-2026-0030", "zyxel")] == ("CRITICAL", "rematch")
    # the unsent INFO "not in our stack" finding is superseded by the real match
    assert ("CVE-2026-0030", "") not in found


def test_real_kev_fixture_end_to_end(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    from waldo.sources.kev import parse_catalog

    events, _, _ = parse_catalog((FIX / "kev" / "catalog.json").read_bytes(), "cisa-kev")
    store(conn, *events)
    result = process(conn, bundle, now=NOW)
    assert result.origin == "seed"
    fortinet = [k for (k, w), v in levels(conn).items() if w == "fortinet"]
    assert fortinet, "the fixture contains Fortinet KEV entries"
    assert all(levels(conn)[(k, "fortinet")][0] == "CRITICAL" for k in fortinet)


# ---------------------------------------------------------------- cases from the 24h live review, 2026-11-23


def test_vendor_gate_on_product_layer(bundle: ConfigBundle) -> None:
    wl = bundle.watchlist
    agent = cve_event("CVE-2026-135208", "kerberos-io", "Kerberos Agent", title="Kerberos Agent auth bypass")
    assert match_events([agent], items(wl, "windows")) == [], "kerberos.io camera agent is not Windows"
    oracle = cve_event("CVE-2026-114938", "Oracle Corporation", "Oracle Java SE")
    assert match_events([oracle], items(wl, "java"))[0].how == "product", "vendor prefix: Oracle Corporation"


def test_entry_without_vendor_is_not_gated(bundle: ConfigBundle) -> None:
    """regreSSHion: Red Hat lists 'OpenSSH' without a vendor next to its own RHEL packages."""
    record = Event(
        source_id="cvelist", guid="CVE-2024-6387", kind="vuln", title="regreSSHion", ids=["CVE-2024-6387"],
        affected=[Affected(product="OpenSSH"), Affected(vendor="Red Hat", product="RHEL 9")],
    )  # fmt: skip
    assert match_events([record], items(bundle.watchlist, "openssh-openssl"))[0].how == "product"


def test_kernel_cves_go_to_linux_kernel_not_ubuntu(bundle: ConfigBundle) -> None:
    kernel = cve_event(
        "CVE-2026-99433", "Linux", "Linux", title="ocfs2/dlm: hold a lock reference",
        summary="In the Linux kernel, a flaw was resolved ... Hardware name: QEMU Ubuntu",
    )  # fmt: skip
    hits = match_events([kernel], items(bundle.watchlist, "linux-kernel", "ubuntu-linux"))
    assert [(h.watch_id, h.how) for h in hits] == [("linux-kernel", "alias")]


OLD = datetime(2024, 1, 5, tzinfo=UTC)
MID = [CvssScore(source="cna", version="3.1", score=7.7)]


def test_noise_caps(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)  # seed
    high = [CvssScore(source="cna", version="3.1", score=9.8)]
    store(
        conn,
        # netty inside "Red Hat build of Keycloak": bundled component
        cve_event("CVE-2026-93488", "Red Hat", "Red Hat build of Keycloak 26.4",
                  title="Io.netty/netty-codec-http: netty: denial of service", cvss=high),
        # old CVE whose record was only updated
        cve_event("CVE-2024-0001", "Fortinet", "FortiOS", cvss=high, published_at=OLD),
        # kernel CVE: low-criticality item
        cve_event("CVE-2026-99999", "Linux", "Linux", summary="In the Linux kernel, a flaw", cvss=high),
        # the real one: Keycloak itself
        cve_event("CVE-2026-96457", "Keycloak", "keycloak-services",
                  title="Keycloak-services: group-admin deny bypass", cvss=MID),
    )  # fmt: skip
    process(conn, bundle, now=NOW)
    found = {k: v[0] for (k, _), v in levels(conn).items()}
    assert found == {
        "CVE-2026-93488": "LOW",
        "CVE-2024-0001": "LOW",
        "CVE-2026-99999": "LOW",
        "CVE-2026-96457": "HIGH",
    }
    reasons = json.loads(
        conn.execute("SELECT reasons FROM findings WHERE threat_key = 'CVE-2026-93488'").fetchone()[0]
    )
    assert any("bundled" in r for r in reasons)


def test_exploited_is_never_capped(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    store(conn, kev_event("CVE-2026-0042", "Linux", "Kernel"))  # low-criticality item, but in KEV
    process(conn, bundle, now=NOW)
    assert levels(conn)[("CVE-2026-0042", "linux-kernel")][0] == "CRITICAL"


def test_queued_key_of_a_merged_threat_is_followed(tmp_path: Path) -> None:
    from waldo.score import current_keys
    from waldo.store import connect, migrate

    conn = connect(tmp_path / "k.db")
    migrate(conn)
    conn.execute("INSERT INTO threats (key, title, first_seen, last_changed, fingerprint)"
                 " VALUES ('CVE-2026-1', 't', 'x', 'x', 'f')")  # fmt: skip
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES ('CVE-2026-1', 'CVE-2026-1')")
    conn.execute("INSERT INTO threat_ids (ident, threat_key) VALUES ('GHSA-aaaa-bbbb-cccc', 'CVE-2026-1')")
    keys = ["GHSA-aaaa-bbbb-cccc", "CVE-2026-1", "GONE-1"]
    assert current_keys(conn, keys) == ["CVE-2026-1"]


def test_a_sent_finding_whose_match_disappeared_is_closed(
    conn: sqlite3.Connection, bundle: ConfigBundle
) -> None:
    """A wrong match fixed later (ADR-080) must not leave its sent finding open for ever (ADR-081)."""
    from waldo.score import CLOSED_BY

    process(conn, bundle, now=NOW)
    store(conn, kev_event("CVE-2026-0030", "Atlassian", "Confluence Data Center"))
    process(conn, bundle, now=NOW)
    conn.execute("UPDATE findings SET state = 'notified', notified_level = level")
    # the same threat, now also listed for an item it never concerned: a sent finding with no match
    conn.execute(
        "INSERT INTO findings (threat_key, watch_id, domain, level, reasons, state, notified_level,"
        " created_at, updated_at, origin) SELECT threat_key, 'gitlab', domain, level, reasons, 'notified',"
        " level, created_at, updated_at, origin FROM findings WHERE threat_key = 'CVE-2026-0030'"
    )
    conn.execute(
        "INSERT INTO findings (threat_key, watch_id, domain, level, reasons, state, created_at, updated_at,"
        " origin) VALUES ('CVE-2026-0030', 'fortinet', 'security', 3, '[]', 'new', '', '', 'live')"
    )
    result = process(conn, bundle, force_rematch=True, now=NOW)
    assert result.origin == "rematch"
    rows = {r[0]: (r[1], r[2]) for r in conn.execute(
        "SELECT watch_id, state, acked_by FROM findings WHERE threat_key = 'CVE-2026-0030'"
    )}  # fmt: skip
    assert rows == {"atlassian": ("notified", None), "gitlab": ("acked", CLOSED_BY)}  # the unsent one is gone
