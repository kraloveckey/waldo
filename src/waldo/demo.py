"""``waldo demo``: example messages for screenshots (ADR-076).

Every message is made up – products of an "Acme" company, CVE-2099-… ids, example.com links,
hosts web-01 … – so a screenshot shows what Waldo sends without showing your environment. They go
to your real channels, each kind where it would normally go; delete them after the screenshots.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta

from waldo.config.loader import ConfigBundle
from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
from waldo.core.models import Level
from waldo.fleet import FleetCve, alert_text
from waldo.notify.digest import Digest, Entry
from waldo.notify.message import Link, Message
from waldo.patch_tuesday import Product, Release
from waldo.patch_tuesday import text as patch_text


def finding(today: date) -> Message:
    return Message(
        finding_id=0, key="CVE-2099-0101", level=Level.CRITICAL,
        title="Unauthenticated remote code execution in the management API",
        watch_id="acme-gateway", watch_name="Acme Gateway",
        what="A crafted request to /api/v2/config lets an unauthenticated attacker run commands as root. "
             "Exploitation has been observed against internet-facing appliances since 14 December.",
        why="affected product: Acme Gateway", reasons=["exploited", "internet-facing"],
        cvss="9.8 (cna v3.1)", epss=0.71, epss_percentile=0.99, exploit="exploited",
        kev_added=(today - timedelta(days=1)).isoformat(), sla="2d", patch_by=today + timedelta(days=2),
        affected=["Acme Gateway >= 7.0, < 7.2.4", "Acme Gateway >= 7.4, < 7.4.1"],
        fixed_in=["7.2.4", "7.4.1"],
        installed="7.2.1 on 3 hosts – in the affected range",
        published=(today - timedelta(days=1)).isoformat(), attack="network | no auth | no user action",
        cwe="CWE-78 OS command injection", tags=["business-critical", "internet-facing"],
        primary=Link("Vendor advisory", "https://example.com/security/ACME-2099-01"),
        links=[Link("Patch", "https://example.com/downloads/gateway-7.4.1"),
               Link("CVE", "https://www.cve.org/"), Link("NVD", "https://nvd.nist.gov/")],
        exploits=[Link("Metasploit module", "https://example.com/metasploit/acme_gateway_rce", True),
                  Link("PoC – github.com/example/acme-poc", "https://example.com/acme-poc")],
        sources=["demo"],
    )  # fmt: skip


def digest(today: date) -> Digest:
    def m(key: str, product: str, level: Level, title: str, cvss: str, poc: str | None = None) -> Message:
        return Message(
            finding_id=int(key.rsplit("-", 1)[1]),
            key=key,
            level=level,
            title=title,
            watch_id=product,
            watch_name=product,
            cvss=cvss,
            published=today.isoformat(),
            exploit="poc" if poc else "none",
            exploits=[Link(f"PoC – {poc}", f"https://example.com/{poc}")] if poc else [],
        )

    msgs = [
        m("CVE-2099-0201", "Acme Gateway", Level.HIGH, "Authentication bypass in SSO", "8.8 (cna)"),
        m("CVE-2099-0202", "Acme Mail", Level.MEDIUM, "Stored XSS in the message preview", "6.1 (cna)",
          poc="example/mail-xss"),
        *(m(f"CVE-2099-03{i:02d}", "Example Browser", Level.MEDIUM, "Use after free in the renderer",
            "8.1 (cna)") for i in range(7)),
        m("CVE-2099-0401", "Acme VPN", Level.LOW, "Denial of service with oversized packets", "5.3 (cna)"),
        m("CVE-2099-0402", "Example SSO", Level.LOW, "Open redirect after logout", "4.3 (cna)"),
    ]  # fmt: skip
    return Digest("demo", [Entry([i], msg) for i, msg in enumerate(msgs)])


def fleet_alert() -> str:
    from waldo.config.schema import FleetRules

    hosts = ["web-01", "web-02", "edge-01"]
    item = FleetCve(cve="CVE-2099-0101", signals=["kev", "exploited"], hosts=hosts,
                    packages=["acme-gateway 7.2.1"], fixed_in=["7.2.4"], score=9.8, epss=0.71,
                    title="Unauthenticated remote code execution in the management API")  # fmt: skip
    proof = ['<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a>',
             '<a href="https://euvd.enisa.europa.eu/">ENISA EUVD</a>']  # fmt: skip
    return alert_text(item, "kev", FleetRules(channels=["demo"]), proof)


def patch_tuesday(today: date) -> str:
    from waldo.patch_tuesday import second_tuesday

    rel = Release(day=second_tuesday(today.year, today.month), total=67, products=[
        Product("Windows Server 2022", 5, [("CVE-2099-1001", 9.8, True), ("CVE-2099-1002", 8.8, False),
                                           ("CVE-2099-1003", 7.8, False)]),
        Product("Microsoft Exchange Server", 4, [("CVE-2099-1101", 8.1, False)]),
        Product("Microsoft Office", 3, [("CVE-2099-1201", 7.8, False), ("CVE-2099-1202", 5.5, False)]),
    ])  # fmt: skip
    return patch_text(rel)


@dataclass
class Target:
    kind: str  # finding | digest | fleet | patch
    ref: str  # channel ref, "tg-security:critical"


def targets(config: ConfigBundle) -> list[Target]:
    """Where each kind would normally go: Telegram topics by name, Discord channels by id."""
    prefer = {"finding": ("critical",), "digest": ("digest",), "fleet": ("environment", "wazuh"),
              "patch": ("security-releases", "releases")}  # fmt: skip
    out: list[Target] = []
    discord: list[str] = []
    for ch in config.channels.channels:
        if not ch.active:
            continue
        if isinstance(ch, TelegramChannel) and ch.topics:
            for kind, names in prefer.items():
                topic = next((n for n in names if n in ch.topics), None)
                if topic:
                    out.append(Target(kind, f"{ch.id}:{topic}"))
        elif isinstance(ch, DiscordChannel):
            discord.append(ch.id)
        elif isinstance(ch, EmailChannel | GoogleChatChannel):
            out += [Target("finding", ch.id), Target("digest", ch.id)]
    for kind, names in prefer.items():  # one Discord channel per kind: the best-named one
        for name in names:
            match = next((c for c in discord if c.removeprefix("discord-") == name), None)
            if match:
                out.append(Target(kind, match))
                break
    return out


def dashboard(now: datetime) -> str:
    """The management page with invented numbers (ADR-076)."""
    from waldo.dashboard import Board, Tile, render

    today = now.date()
    counts = [(4, 3), (7, 6), (3, 5), (9, 4), (5, 7), (6, 6), (2, 4), (8, 5)]
    weeks = [(today - timedelta(days=today.weekday() + 7 * i), f, d) for i, (f, d) in enumerate(counts)][::-1]
    trend = [
        (today - timedelta(days=i), v) for i, v in enumerate([3, 4, 4, 6, 7, 5, 5, 8, 9, 7, 6, 6, 5, 4])
    ][::-1]
    board = Board(
        generated=now, weeks=weeks, overdue_trend=trend,
        tiles=[
            Tile("overdue", "Overdue patches", 3, "watchlist findings past their deadline", -2),
            Tile("fleet_overdue", "Overdue on the fleet", 2, "exploited CVEs on hosts past the deadline", 1),
            Tile("fleet_attacked", "Attacked now, on our hosts", 1, "honeypots see it used this week", 0),
            Tile("fleet_kev", "CISA KEV on our hosts", 4, "known exploited, present", -1),
            Tile("exposure_cves", "CVEs on public IPs", 0, "listed by Shodan for our names", -3),
        ],
        overdue=[
            {"key": "CVE-2099-0101", "item": "acme-gateway", "level": "critical", "days": 4,
             "due": (today - timedelta(days=4)).isoformat(), "kev": True, "id": 1},
            {"key": "CVE-2099-0201", "item": "acme-gateway", "level": "high", "days": 2,
             "due": (today - timedelta(days=2)).isoformat(), "kev": False, "id": 2},
            {"key": "CVE-2099-0502", "item": "example-sso", "level": "high", "days": 1,
             "due": (today - timedelta(days=1)).isoformat(), "kev": False, "id": 3},
        ],
        fleet=[
            {"cve": "CVE-2099-0101", "signals": "in CISA KEV, exploited", "attacked": True, "hosts": 3,
             "names": "web-01, web-02, edge-01", "packages": "acme-gateway 7.2.1", "fixed": "7.2.4",
             "cvss": 9.8, "overdue": 4},
            {"cve": "CVE-2099-0611", "signals": "in CISA KEV", "attacked": False, "hosts": 12,
             "names": "app-01, app-02, app-03 +9", "packages": "example-ssl 3.0.2", "fixed": "3.0.15",
             "cvss": 7.5, "overdue": None},
            {"cve": "CVE-2099-0712", "signals": "weaponized", "attacked": False, "hosts": 2,
             "names": "ci-01, ci-02", "packages": "example-ci 2.4", "fixed": "no fix yet", "cvss": 8.8,
             "overdue": None},
        ],
        eol=[{"item": "example-db", "cycle": "13", "when": "within 60 days", "ended": False}],
        sources=(26, []),
        fleet_stats={"agents": 120, "cves": 38, "detections": 412},
    )  # fmt: skip
    return render(board)
