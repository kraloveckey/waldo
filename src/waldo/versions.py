"""Your versions against affected ranges (ADR-039).

Where the installed versions come from, per watch item:

* ``deployed.version`` in the watchlist, written by hand;
* SBOMs (ADR-047): components that are the item (purl, name or ``match.packages``);
* the Wazuh package inventory – every (package, version) on the fleet with its host count. A
  package belongs to an item when its name is listed in ``match.packages``, or when the name, or
  its family (python3-pip → pip), equals the item's name or id or fully matches one of its
  aliases. A partial match is not enough: '\\bdocker\\b' must not pull in python3-docker.

The verdict for a finding (``version_verdict`` in the rules):

* ``affected`` – Wazuh itself found this CVE in one of the item's packages (distro-aware, so
  backported fixes count), or an installed version lies in an affected range;
* ``not_affected`` – every installed version is at or above the upper bound of every affected
  range of the item's product. Conservative on purpose: a capped finding must really be fixed;
* ``unknown`` – no installed version, no usable range, or a version that cannot be compared.

Versions are compared as upstream versions: the Debian epoch (``1:``) and revision
(``-1ubuntu3.14``) are dropped, so a distro package with a backported fix may read as affected –
the safe direction.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass

from waldo.config.loader import ConfigBundle
from waldo.config.schema import WatchItem
from waldo.core.models import Event, VersionRange
from waldo.match import CompiledItem, purl_base

VersionKey = tuple[int, ...]
NUMERIC = re.compile(r"^(\d+(?:\.\d+)*)")
OPEN = {None, "", "0", "*", "-", "n/a", "unspecified"}


def upstream(version: str) -> str:
    """'1:2.25.1-1ubuntu3.14' → '2.25.1'; '150.0.7871.125' stays."""
    v = version.strip()
    v = re.sub(r"^\d+:", "", v)
    v = v.lstrip("vV")
    return re.split(r"[-+~]", v, maxsplit=1)[0]


def key(version: str | None) -> VersionKey | None:
    if version is None:
        return None
    found = NUMERIC.match(upstream(version))
    if not found:
        return None
    parts = [int(p) for p in found[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()  # 2.0 == 2.0.0
    return tuple(parts)


def contains(r: VersionRange, v: VersionKey) -> bool | None:
    """Is v in the range? None when the range cannot be read."""
    low = None if r.version in OPEN else key(r.version)
    if r.version not in OPEN and low is None:
        return None
    if r.less_than or r.less_than_or_equal:
        high = key(r.less_than or r.less_than_or_equal)
        if high is None:
            return None
        above = v >= low if low is not None else True
        return above and (v < high if r.less_than else v <= high)
    if low is None:
        return None  # "affected" with no version: says nothing
    return v == low  # a single affected version


def upper_bound(r: VersionRange) -> bool:
    return bool(r.less_than or r.less_than_or_equal) or r.version not in OPEN


# ---------------------------------------------------------------- which package is whose


def owns(item: WatchItem, package: str) -> bool:
    from waldo.fleet import family

    name = package.lower().strip()
    if item.match.packages:  # an explicit list is the whole truth for this item
        return name in {p.lower() for p in item.match.packages}
    # a language binding is another product: python3-docker is not Docker
    binding = name.startswith(("python", "ruby-", "node-", "golang-", "libjs-", "php-", "perl-"))
    names = {name} if binding else {name, family(name)}
    if names & {item.name.lower(), item.id.lower()}:
        return True
    return any(
        re.fullmatch(a.strip("^$").replace("\\b", ""), n, re.IGNORECASE)
        for a in item.match.aliases
        for n in names
    )


def map_fleet_versions(conn: sqlite3.Connection, config: ConfigBundle) -> dict[str, set[str]]:
    """Rebuild fleet_item_versions from fleet_package_versions; returns the items whose versions
    changed, with their old and new version sets folded together (for rescoring)."""
    items = [i for i in config.watchlist.items if i.active]
    before: dict[str, set[str]] = {}
    for row in conn.execute("SELECT watch_id, package, version FROM fleet_item_versions"):
        before.setdefault(row[0], set()).add(f"{row[1]} {row[2]}")
    rows = conn.execute("SELECT name, version, hosts FROM fleet_package_versions").fetchall()
    by_name: dict[str, list[sqlite3.Row]] = {}
    for row in rows:
        by_name.setdefault(row["name"], []).append(row)
    after: dict[str, set[str]] = {}
    out = []
    for name, versions in by_name.items():
        for item in items:
            if owns(item, name):
                for row in versions:
                    out.append((item.id, name, row["version"], row["hosts"]))
                    after.setdefault(item.id, set()).add(f"{name} {row['version']}")
    conn.execute("DELETE FROM fleet_item_versions")
    conn.executemany(
        "INSERT OR REPLACE INTO fleet_item_versions (watch_id, package, version, hosts) VALUES (?, ?, ?, ?)",
        out,
    )
    return {w for w in before.keys() | after.keys() if before.get(w) != after.get(w)}  # type: ignore[return-value]


@dataclass
class Installed:
    package: str
    version: str
    hosts: int | None  # None: deployed.version from the watchlist


def installed(conn: sqlite3.Connection, item: WatchItem) -> list[Installed]:
    rows = conn.execute(
        "SELECT package, version, hosts FROM fleet_item_versions WHERE watch_id = ? ORDER BY hosts DESC",
        (item.id,),
    )
    out = [Installed(r[0], r[1], r[2]) for r in rows]
    sbom = conn.execute(
        "SELECT package, version, hosts FROM sbom_item_versions WHERE watch_id = ? ORDER BY hosts DESC",
        (item.id,),
    )
    out += [Installed(r[0], r[1], r[2]) for r in sbom]  # hosts: SBOMs that list it
    probed = conn.execute("SELECT version FROM item_probes WHERE watch_id = ?", (item.id,)).fetchone()
    if probed and probed[0]:
        out.insert(0, Installed(item.name, probed[0], None))  # the service said so itself
    elif item.deployed and item.deployed.version:
        out.insert(0, Installed(item.name, item.deployed.version, None))
    return out


# ---------------------------------------------------------------- the verdict

NOISE = {
    "lib",
    "common",
    "utils",
    "bin",
    "core",
    "data",
    "doc",
    "dev",
    "tools",
    "client",
    "server",
    "x64",
    "x86",
}


def tokens(text: str) -> set[str]:
    words = (re.sub(r"\d+$", "", w) for w in re.split(r"[^a-z0-9]+", text.lower()))
    return {w for w in words if len(w) > 1} - NOISE


def product_entries(item: WatchItem, events: Iterable[Event]) -> list[tuple[str, list[VersionRange]]]:
    """The item's own products in the records with their affected ranges (not other products)."""
    ci = CompiledItem(item)
    out = []
    for event in events:
        for a in event.affected:
            label = " ".join(x for x in (a.vendor, a.product, a.package) if x)
            cpe_hit = any(":".join(c.split(":")[3:5]).lower() in ci.cpes for c in a.cpes if c.count(":") >= 5)
            purl_hit = bool(a.purl) and purl_base(a.purl or "") in ci.purls
            if not (cpe_hit or purl_hit or (label and ci.text_hit(label))):
                continue
            ranges = [r for r in a.versions if r.status == "affected"]
            if ranges:
                out.append((label, ranges))
    return out


def ranges_for(item: WatchItem, events: Iterable[Event]) -> list[VersionRange]:
    return [r for _, ranges in product_entries(item, events) for r in ranges]


def pairs_for(
    found: list[Installed], entries: list[tuple[str, list[VersionRange]]]
) -> list[tuple[Installed, list[VersionRange]]]:
    """Each installed package against the entries of its own product only: an item that covers
    several products (TeamViewer and AnyDesk) never compares one with the other's ranges.
    deployed.version (hosts None) is the item's own product: every entry."""
    out = []
    for inst in found:
        own = tokens(inst.package)
        for label, ranges in entries:
            if inst.hosts is None or (own and own <= tokens(label)):
                out.append((inst, ranges))
    return out


def above(r: VersionRange, v: VersionKey) -> bool | None:
    """Is v newer than everything the range covers? Below the range is not proof: the package
    may be another product with the same name."""
    bound = r.less_than or r.less_than_or_equal
    if bound:
        high = key(bound)
        return None if high is None else (v >= high if r.less_than else v > high)
    if r.version in OPEN:
        return None
    exact = key(r.version)
    return None if exact is None else v > exact


def verdict(versions: list[str], ranges: list[VersionRange], wazuh_found: bool) -> str:
    return verdict_pairs([(v, ranges) for v in versions], wazuh_found)


def verdict_pairs(pairs: list[tuple[str, list[VersionRange]]], wazuh_found: bool) -> str:
    if wazuh_found:
        return "affected"
    if not pairs:
        return "unknown"
    checked = []
    for version, ranges in pairs:
        k = key(version)
        if k is None or not ranges:
            return "unknown"
        checked.append((k, ranges))
    if any(contains(r, k) is True for k, ranges in checked for r in ranges):
        return "affected"
    if all(fixed(k, ranges) for k, ranges in checked):
        return "not_affected"
    return "unknown"


def fixed(v: VersionKey, ranges: list[VersionRange]) -> bool:
    """v is in no range and past the end of one that covers its own line (9.0.99 after
    "9.0.0 to < 9.0.99"); being below every range proves nothing."""
    if any(contains(r, v) is not False for r in ranges):
        return False
    for r in ranges:
        low = None if r.version in OPEN else key(r.version)
        if (low is None or v >= low) and above(r, v) is True:
            return True
    return False


def wazuh_found(conn: sqlite3.Connection, item: WatchItem, idents: list[str]) -> bool:
    if not idents:
        return False
    marks = ",".join("?" * len(idents))
    rows = conn.execute(
        f"SELECT DISTINCT package FROM fleet_vulns WHERE inactive_kernel = 0 AND cve IN ({marks})",  # noqa: S608
        idents,
    ).fetchall()
    return any(owns(item, r[0]) for r in rows)


@dataclass
class ItemVersions:
    verdict: str
    relevant: list[Installed]  # the installed packages that are the record's product


def assess(conn: sqlite3.Connection, item: WatchItem, key_: str, events: list[Event]) -> ItemVersions:
    idents = [r[0] for r in conn.execute("SELECT ident FROM threat_ids WHERE threat_key = ?", (key_,))]
    found = wazuh_found(conn, item, [i for i in idents if i.startswith("CVE-")])
    pairs = pairs_for(installed(conn, item), product_entries(item, events))
    relevant = list({id(p[0]): p[0] for p in pairs}.values())
    return ItemVersions(verdict_pairs([(i.version, r) for i, r in pairs], found), relevant)


def item_verdict(conn: sqlite3.Connection, item: WatchItem, key_: str, events: list[Event]) -> str:
    return assess(conn, item, key_, events).verdict
