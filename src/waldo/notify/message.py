"""Channel-neutral message built from a finding (ARCHITECTURE §8).

Every message answers: what happened, why it concerns us, how risky it is, what to do – with direct
links. Renderers (Telegram, Discord, ...) only decide the layout.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Literal

from waldo.config.loader import ConfigBundle
from waldo.config.schema import WatchItem
from waldo.core.models import Affected, Event, Level, VersionRange
from waldo.correlate import events_of
from waldo.match import norm_vendor

SUMMARY_LIMIT = 600
MAX_LINKS = 4
MAX_EXPLOITS = 4
NOISE_HOSTS = ("nvd.nist.gov", "cve.org", "cisa.gov/known-exploited")
ACTION_CUT = re.compile(r",\s*ensuring\b|\.\s|\s\(see URL", re.IGNORECASE)

# Severity scale used by most vulnerability tools: critical stands apart, high is red.
LEVEL_ICON = {"CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "⚪"}

# CVSS base metrics that answer "can it reach me": attack vector, privileges, user interaction.
AV = {"N": "network", "A": "adjacent network", "L": "local", "P": "physical"}
PR = {"N": "no auth", "L": "low privileges", "H": "high privileges"}
UI = {"N": "no user action", "R": "user action", "P": "user action", "A": "user action"}

# The most common CWE ids, so the type reads as words; others show the bare id.
CWE_NAMES = {
    "CWE-20": "improper input validation",
    "CWE-22": "path traversal",
    "CWE-77": "command injection",
    "CWE-78": "OS command injection",
    "CWE-79": "cross-site scripting",
    "CWE-89": "SQL injection",
    "CWE-94": "code injection",
    "CWE-119": "memory corruption",
    "CWE-122": "heap overflow",
    "CWE-125": "out-of-bounds read",
    "CWE-190": "integer overflow",
    "CWE-200": "information disclosure",
    "CWE-269": "privilege management",
    "CWE-276": "incorrect default permissions",
    "CWE-284": "improper access control",
    "CWE-287": "improper authentication",
    "CWE-288": "authentication bypass",
    "CWE-306": "missing authentication",
    "CWE-352": "CSRF",
    "CWE-400": "resource exhaustion",
    "CWE-416": "use after free",
    "CWE-434": "unrestricted file upload",
    "CWE-476": "NULL pointer dereference",
    "CWE-502": "unsafe deserialization",
    "CWE-601": "open redirect",
    "CWE-611": "XXE",
    "CWE-639": "authorization bypass (IDOR)",
    "CWE-787": "out-of-bounds write",
    "CWE-798": "hard-coded credentials",
    "CWE-862": "missing authorization",
    "CWE-863": "incorrect authorization",
    "CWE-918": "SSRF",
    "CWE-1321": "prototype pollution",
}


def attack_from_vector(vector: str | None) -> str | None:
    """ "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/…" → "network | no auth | no user action"."""
    if not vector:
        return None
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    words = [AV.get(parts.get("AV", "")), PR.get(parts.get("PR", "")), UI.get(parts.get("UI", ""))]
    found = [w for w in words if w]
    return " | ".join(found) if found else None


def cwe_text(cwes: list[str]) -> str | None:
    if not cwes:
        return None
    first = cwes[0]
    name = CWE_NAMES.get(first)
    return f"{first} {name}" if name else first


@dataclass(frozen=True)
class Link:
    label: str
    url: str
    verified: bool = False  # a Metasploit module, a verified Exploit-DB entry, a Nuclei template (ADR-058)


@dataclass
class Message:
    finding_id: int
    key: str
    level: Level
    title: str
    watch_id: str
    watch_name: str
    escalated_from: Level | None = None
    # "new": a CVE published shortly before Waldo found it; "updated": an older record that a source
    # changed (new CPE, new KEV entry, …) – so an old CVE never reads like fresh news
    novelty: Literal["new", "updated"] = "new"
    change: str | None = None  # what changed, for updated records and raised levels
    what: str | None = None
    why: str | None = None
    reasons: list[str] = field(default_factory=list)
    cvss: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None  # 0.97 = scored higher than 97% of CVEs
    kev_added: str | None = None
    ransomware: bool = False
    exploit: str = "none"
    action: str | None = None
    due: date | None = None
    sla: str | None = None
    primary: Link | None = None
    links: list[Link] = field(default_factory=list)
    exploits: list[Link] = field(default_factory=list)
    research: list[Link] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    published: str | None = None
    attack: str | None = None  # "network | no auth | no user action", from the CVSS vector
    cwe: str | None = None  # "CWE-94 code injection"
    affected: list[str] = field(default_factory=list)  # "FortiOS >= 7.2.0, < 7.2.7"
    affected_more: int = 0
    fixed_in: list[str] = field(default_factory=list)  # "7.2.7"
    installed: str | None = None  # your versions (ADR-039): "9.0.58 on 3 hosts – in the affected range"
    patch_by: date | None = None  # first seen + SLA
    tags: list[str] = field(default_factory=list)  # "business-critical", "internet-facing"
    product: str | None = None  # the product that matched, for items that group several products
    test: bool = False

    @property
    def signal(self) -> str | None:
        """The one line that says why to look now, or None."""
        if self.kev_added or self.exploit == "exploited":
            text = "Exploited in the wild"
            if self.kev_added:
                text += f" · CISA KEV since {_day(self.kev_added)}"
            return text + (" · used by ransomware" if self.ransomware else "")
        if self.exploit in ("poc", "weaponized"):
            return "Public exploit available" if self.exploit == "weaponized" else "Public PoC available"
        if self.epss is not None and self.epss >= 0.1:
            return f"Likely to be exploited · EPSS {self.epss:.0%}"
        return None

    @property
    def cvss_value(self) -> str | None:
        return self.cvss.split(" ", 1)[0] if self.cvss else None

    @property
    def icon(self) -> str:
        return LEVEL_ICON[self.level.name]

    @property
    def headline(self) -> str:
        return f"{self.key} – {self.title}"


def _day(value: str | date) -> str:
    d = value if isinstance(value, date) else date.fromisoformat(str(value)[:10])
    return f"{d.day} {d.strftime('%b')}"


def _range(v: VersionRange) -> str | None:
    if v.status == "unaffected":
        return None
    start = v.version if v.version not in (None, "", "0", "*", "n/a") else None
    if v.less_than:
        return f">= {start}, < {v.less_than}" if start else f"< {v.less_than}"
    if v.less_than_or_equal:
        return f">= {start}, <= {v.less_than_or_equal}" if start else f"<= {v.less_than_or_equal}"
    return start


VERSION_TAIL = re.compile(r"^(.*?)\s+v?(\d+(?:\.\d+)+)$")  # "Product 26.4.18" -> ("Product", "26.4.18")


def _not_affected(a: Affected) -> bool:
    """An entry that names a product only to say it is not affected: default unaffected, nothing affected.

    Default *affected* with "unaffected from X" versions is the opposite – affected below X, fixed in X.
    """
    return a.default_status == "unaffected" and not any(v.status == "affected" for v in a.versions)


def _unaffected_from(a: Affected) -> list[str]:
    """Versions from which a default-affected product is fixed ("26.4.18-1", up to "*" or open-ended)."""
    if a.default_status != "affected":
        return []
    return [
        v.version for v in a.versions
        if v.status == "unaffected" and v.version and v.version not in ("0", "*")
        and v.less_than in (None, "*") and v.less_than_or_equal in (None, "*")
    ]  # fmt: skip


def _affected(
    events: list[Event], vendors: set[str], aliases: list[re.Pattern[str]]
) -> tuple[list[str], int, list[str]]:
    """The affected entries for *this* watch item: product + version ranges, how many more, fixed versions.

    An advisory often lists a whole product family (VMware: 20 products); only entries whose vendor
    passes the item's vendor gate and whose product matches one of its aliases are shown. If none match
    (CPE-only matches), the vendor-gated entries are used.
    """
    gated: list[tuple[str, list[str], list[str], bool]] = []
    unaffected: list[str] = []  # products the record lists as not affected (fixed streams)
    seen_package: dict[str, str | None] = {}
    for e in events:
        for a in e.affected:
            name = a.product or a.package
            if not name or (
                vendors and a.vendor and not any(norm_vendor(a.vendor).startswith(v) for v in vendors)
            ):
                continue
            if _not_affected(a):
                unaffected.append(name)
                continue
            label = f"{a.vendor or ''} {name}".strip()
            hit = any(p.search(label) or p.search(name) for p in aliases)
            from_fix = _unaffected_from(a)
            ranges = [r for r in (_range(v) for v in a.versions) if r] + [f"< {x}" for x in from_fix]
            fixed = [
                v.less_than for v in a.versions
                if v.status != "unaffected" and v.less_than and not v.less_than.startswith("*")
            ] + from_fix  # fmt: skip
            same = next((g for g in gated if g[0] == name), None)
            if same is not None:
                if a.package == seen_package.get(name):  # one package, several ranges (GHSA): merge
                    same[1].extend(r for r in ranges if r not in same[1])
                    same[2].extend(f for f in fixed if f not in same[2])
                continue  # one product, several packages (Red Hat builds): the first tells enough
            seen_package[name] = a.package
            gated.append((name, ranges, fixed, hit))
    # Red Hat names its fixed stream as a product of its own: "Keycloak 26.4" affected,
    # "Keycloak 26.4.18" unaffected – the trailing version of the second is the fix.
    streams = [(m[1].lower(), m[2]) for g in gated if (m := VERSION_TAIL.match(g[0]))]
    stream_fixes = [
        m[2] for u in unaffected
        if (m := VERSION_TAIL.match(u))
        and any(m[1].lower() == stem and m[2].startswith(ver + ".") for stem, ver in streams)
    ]  # fmt: skip
    chosen = [g for g in gated if g[3]] or gated
    lines: list[str] = []
    # a fixed stream named as a product ("Keycloak 26.4.18") reads better than package builds
    fixed_all: list[str] = list(dict.fromkeys(stream_fixes))
    for name, ranges, fixed, _ in chosen:
        line = name + (f" {', '.join(ranges[:2])}" + (" …" if len(ranges) > 2 else "") if ranges else "")
        if line not in lines:
            lines.append(line)
        if not stream_fixes:
            fixed_all += [f for f in fixed if f not in fixed_all]
    return lines[:2], max(0, len(lines) - 2), fixed_all[:3]


# watchlist criticality and exposure in words: why this item's findings rank higher
CRITICALITY_TAG = {"crown_jewel": "business-critical", "high": "important", "normal": None, "low": None}
EXPOSURE_TAG = {"internet": "internet-facing", "desktop": "workstations", "internal": None}
GENERIC_ACTION = re.compile(
    r"^apply (?:mitigations|updates) (?:per|in accordance with) vendor instructions", re.IGNORECASE
)
TITLE_PREFIX = re.compile(r"^([\w .+-]{2,60}):\s+(?=\1:\s)", re.IGNORECASE)


def _short_action(text: str | None) -> str | None:
    """CISA's required action, unless it is the generic "apply mitigations per vendor instructions"."""
    if not text or GENERIC_ACTION.match(text.strip()):
        return None
    return ACTION_CUT.split(text, maxsplit=1)[0].strip().rstrip(".") or None


def clean_title(title: str) -> str:
    """Drop a repeated product prefix: "Keycloak-services: keycloak-services: x" → "keycloak-services: x"."""
    title = TITLE_PREFIX.sub("", title.strip())
    return title[:1].upper() + title[1:]


def _duration(seconds: float) -> str:
    hours = int(seconds // 3600)
    return f"{hours // 24}d" if hours >= 48 and hours % 24 == 0 else f"{hours}h"


GENERIC_TITLES = {"vendor advisory", "advisory", "patch", "vendor-advisory", "x_refsource_misc", "url"}


def _host(url: str) -> str:
    return re.sub(r"^www\.", "", url.split("/")[2]) if "://" in url else url


EDB_URL = re.compile(r"exploit-db\.com/exploits/(\d+)")


def exploit_label(ref_type: str, url: str, verified: bool) -> str:
    """ "Metasploit module", "Exploit-DB 51234", "Nuclei template" or "PoC (unverified) – host"."""
    if "rapid7/metasploit-framework" in url:
        return "Metasploit module"
    if "projectdiscovery/nuclei-templates" in url:
        return "Nuclei template"
    if found := EDB_URL.search(url):
        return f"Exploit-DB {found[1]}" + ("" if verified else " (unverified)")
    return ("PoC (unverified)" if ref_type == "poc" else "Exploit") + f" – {_label('x', None, url)}"


def _label(ref_type: str, title: str | None, url: str) -> str:
    if title and len(title) <= 40 and not title.startswith("http") and title.lower() not in GENERIC_TITLES:
        return title
    host = _host(url)
    return f"Patch ({host})" if ref_type == "patch" else host


EVIDENCE_PATTERNS = [
    (re.compile(r"^affected product '(.+)' ~ /.*/$"), r"affected product: \1"),
    (re.compile(r"^(title|summary) ~ /.*?/: (.*)$"), r"named in the \1: \2"),
]


PRODUCT_EVIDENCE = re.compile(r"^affected product '(.+?)'")
REPEATED_LEAD = re.compile(r"^(.{2,40}?) \1\b", re.IGNORECASE)


def matched_product(evidence: str | None, item_name: str) -> str | None:
    """For an item that groups products ("sudo / polkit / curl"), the one that matched: "Sudo"."""
    if " / " not in item_name or not evidence:
        return None
    if evidence.startswith("CPE "):  # "CPE elastic:kibana" → "Kibana"
        product = evidence.removeprefix("CPE ").split(":")[-1].replace("_", " ")
        return product.title() if product.islower() else product
    if evidence.startswith("package "):  # "package pkg:golang/github.com/grafana/grafana" → "grafana"
        return evidence.rsplit("/", 1)[-1][:60] or None
    m = PRODUCT_EVIDENCE.match(evidence)
    if not m:
        return None
    name = REPEATED_LEAD.sub(r"\1", m.group(1).strip())  # "Sudo Sudo" → "Sudo"
    return name[:60] or None


def human_evidence(evidence: str | None) -> str | None:
    """Matcher evidence without the regex, e.g. "affected product: Keycloak keycloak-services"."""
    if not evidence:
        return None
    for pattern, repl in EVIDENCE_PATTERNS:
        if pattern.match(evidence):
            return pattern.sub(repl, evidence)
    return evidence


NEW_DAYS = 14  # published within two weeks of the finding: new; older: an updated record
SOURCE_LABEL = {
    "nvd": "NVD", "ghsa": "GitHub advisory", "cvelist": "the CVE record", "cisa-kev": "CISA KEV",
    "epss": "EPSS", "poc-in-github": "the PoC index",
}  # fmt: skip
HOW_LABEL = {"cpe": "CPE", "purl": "package", "alias": "name"}


def _latest_source(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute(
        "SELECT e.source_id FROM event_threats et JOIN events e ON e.id = et.event_id"
        " WHERE et.threat_key = ? ORDER BY e.collected_at DESC LIMIT 1",
        (key,),
    ).fetchone()
    return row[0] if row else None


def novelty_of(published: str | None, found: str) -> Literal["new", "updated"]:
    if not published:
        return "new"
    age = datetime.fromisoformat(found[:10]) - datetime.fromisoformat(published[:10])
    return "new" if age.days <= NEW_DAYS else "updated"


def change_text(
    novelty: str, escalated_from: Level | None, level: Level, reasons: list[str],
    source: str | None, how: str | None, evidence: str | None,
) -> str | None:  # fmt: skip
    """ "LOW → HIGH: in CISA KEV" or "NVD updated it; matched by CPE microsoft:windows_server_2016"."""
    if escalated_from is not None:
        why = "; ".join(r for r in reasons[:2] if r)
        return f"{escalated_from.name} → {level.name}" + (f": {why}" if why else "")
    if novelty != "updated":
        return None
    parts = [f"{SOURCE_LABEL.get(source or '', source)} updated it"] if source else []
    if how:
        detail = (evidence or "").removeprefix("CPE ").removeprefix("PURL ") if how != "alias" else None
        parts.append(f"matched by {HOW_LABEL.get(how, how)}" + (f" {detail}" if detail else ""))
    return "; ".join(parts) or None


VERDICT_TEXT = {"affected": "in the affected range", "not_affected": "not affected"}


def _installed(conn: sqlite3.Connection, item: WatchItem, key: str, events: list[Event]) -> str | None:
    """Your versions of the record's product and what they mean for it (ADR-039)."""
    from waldo.versions import assess

    result = assess(conn, item, key, events)
    found = result.relevant
    if not found:
        return None
    shown = [f"{i.version} on {i.hosts} host{'s' if i.hosts != 1 else ''}" if i.hosts is not None
             else f"{i.version} (watchlist)" for i in found[:3]]  # fmt: skip
    more = f" +{len(found) - 3}" if len(found) > 3 else ""
    verdict = VERDICT_TEXT.get(result.verdict)
    return ", ".join(shown) + more + (f" – {verdict}" if verdict else "")


def build_message(conn: sqlite3.Connection, finding_id: int, config: ConfigBundle) -> Message:
    f = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if f is None:
        raise KeyError(f"finding {finding_id} not found")
    t = conn.execute("SELECT * FROM threats WHERE key = ?", (f["threat_key"],)).fetchone()
    m = conn.execute(
        "SELECT how, evidence FROM matches WHERE threat_key = ? AND watch_id = ?",
        (f["threat_key"], f["watch_id"]),
    ).fetchone()
    refs = conn.execute(
        "SELECT type, url, title, source_id, verified FROM refs WHERE threat_key = ?"
        " ORDER BY first_seen, rowid",
        (f["threat_key"],),
    ).fetchall()
    events = events_of(conn, f["threat_key"])
    items = {i.id: i for i in config.watchlist.items}
    item = items.get(f["watch_id"])
    level = Level(f["level"])

    kev = next((e.kev for e in events if e.kev), None)
    summary = t["summary"] or ""
    if len(summary) > SUMMARY_LIMIT:
        summary = summary[:SUMMARY_LIMIT].rsplit(" ", 1)[0] + " …"

    links: list[Link] = []
    primary: Link | None = None
    useful = [r for r in refs if not any(h in r["url"] for h in NOISE_HOSTS)]
    typed = [r for r in useful if r["type"] in ("advisory", "patch")]
    # no tagged advisory (Red Hat and others rarely tag): fall back to the vendor's untyped links
    # one link per host: five kernel stable commits read as noise, "git.kernel.org (+4)" does not
    extra: dict[str, int] = {}
    for r in typed or [r for r in useful if r["type"] == "other"][:2]:
        host = _host(r["url"])
        if host in extra:
            extra[host] += 1
            continue
        extra[host] = 0
        link = Link(_label(r["type"], r["title"], r["url"]), r["url"])
        if primary is None and r["type"] in ("advisory", "other"):
            primary = link
        elif len(links) < MAX_LINKS:
            links.append(link)

    def more(link: Link) -> Link:
        n = extra.get(_host(link.url), 0)
        return Link(f"{link.label} (+{n} more)", link.url) if n else link

    primary = more(primary) if primary else None
    links = [more(link) for link in links]
    key = t["key"]
    if key.startswith("CVE-"):
        links.append(Link("CVE", f"https://www.cve.org/CVERecord?id={key}"))
        links.append(Link("NVD", f"https://nvd.nist.gov/vuln/detail/{key}"))
    if t["kev"]:
        links.append(
            Link(
                "CISA KEV",
                f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={key}",
            )
        )
    if primary is None and links:
        primary = links.pop(0) if links[0].label not in ("CVE", "NVD") else links[0]
    # detection rules (ADR-077): how to catch the attack, next to how to fix it
    links += [
        Link("Sigma rule", r["url"])
        for r in refs
        if r["type"] == "scanner" and not r["verified"] and str(r["title"] or "").startswith("Sigma")
    ][:2]

    exploits = sorted(
        (
            Link(exploit_label(r["type"], r["url"], bool(r["verified"])), r["url"], bool(r["verified"]))
            for r in refs
            if r["type"] in ("exploit", "poc") or (r["type"] == "scanner" and r["verified"])
        ),
        key=lambda link: not link.verified,  # stable: a ready-made exploit first, then PoCs in order
    )[:MAX_EXPLOITS]
    research = [
        Link(_label(r["type"], r["title"], r["url"]), r["url"]) for r in refs if r["type"] == "writeup"
    ][:3]

    sla = config.rules.sla.get(level.name)
    notified = f["notified_level"]
    vendors = {norm_vendor(v) for v in item.match.vendors} if item else set()
    aliases = [re.compile(a, re.IGNORECASE) for a in item.match.aliases] if item else []
    affected, affected_more, fixed_in = _affected(events, vendors, aliases)
    installed_text = _installed(conn, item, key, events) if item is not None else None
    tags: list[str] = []
    if item is not None:
        crit = CRITICALITY_TAG.get(item.criticality or config.watchlist.defaults.criticality)
        expo = EXPOSURE_TAG.get(item.exposure or config.watchlist.defaults.exposure)
        tags = [t for t in (crit, expo) if t]
    patch_by = None
    if sla is not None:
        patch_by = (datetime.fromisoformat(f["created_at"]) + timedelta(seconds=sla.total_seconds())).date()
    if kev and kev.due_date and (patch_by is None or kev.due_date < patch_by):
        patch_by = kev.due_date
    scores = [c for e in events for c in e.cvss if c.vector and not c.version.startswith("2")]
    best = next((c for c in scores if t["cvss"] is not None and abs(c.score - t["cvss"]) < 0.05), None)
    chosen = best or (scores[0] if scores else None)
    attack = attack_from_vector(chosen.vector if chosen else None)
    cwes = sorted({c for e in events for c in e.cwes} | {c for e in events if e.kev for c in e.kev.cwes})
    escalated_from = Level(notified) if notified is not None and notified < f["level"] else None
    published = t["published_at"][:10] if t["published_at"] else None
    novelty = novelty_of(published, f["created_at"])
    reasons = json.loads(f["reasons"])
    change = change_text(
        novelty, escalated_from, level, reasons, _latest_source(conn, key),
        m["how"] if m else None, m["evidence"] if m else None,
    )  # fmt: skip
    return Message(
        finding_id=finding_id,
        key=key,
        level=level,
        title=clean_title(t["title"]),
        watch_id=f["watch_id"],
        watch_name=item.name if item else "not in the watchlist",
        escalated_from=escalated_from,
        novelty=novelty,
        change=change,
        what=summary or None,
        why=human_evidence(m["evidence"]) if m else None,
        product=matched_product(m["evidence"] if m else None, item.name if item else ""),
        reasons=reasons,
        cvss=f"{t['cvss']:.1f} ({t['cvss_source']})" if t["cvss"] is not None else None,
        epss=t["epss"],
        epss_percentile=t["epss_percentile"],
        kev_added=t["kev_added_at"][:10] if t["kev_added_at"] else None,
        ransomware=bool(t["ransomware"]),
        exploit=t["exploit_maturity"],
        action=_short_action(kev.required_action if kev else None),
        due=kev.due_date if kev else None,
        sla=_duration(sla.total_seconds()) if sla else None,
        primary=primary,
        links=[link for link in links if link != primary],
        exploits=exploits,
        research=research,
        sources=sorted({e.source_id for e in events}),
        published=t["published_at"][:10] if t["published_at"] else None,
        attack=attack,
        cwe=cwe_text(cwes),
        affected=affected,
        affected_more=affected_more,
        fixed_in=fixed_in,
        installed=installed_text,
        patch_by=patch_by,
        tags=tags,
    )
