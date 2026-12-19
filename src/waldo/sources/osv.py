"""OSV: which version fixes a fleet detection (ADR-070).

Wazuh often knows a CVE is on a host but not which version fixes it: language packages (PyPI, npm)
and many kernel detections come without a "Package less than X" condition. OSV (``api.osv.dev``,
public, no account) answers that:

* Debian and Ubuntu packages – the distribution's own record for the CVE (``UBUNTU-CVE-…``,
  ``DEBIAN-CVE-…``) lists each source package per release with its fixed version, or none yet.
  Wazuh reports binary packages; a kernel binary (``linux-image-6.8.0-1021-aws``) maps to its source
  package (``linux-aws``, ``linux-aws-6.8``, ``linux-hwe-6.8``, ``linux``) by flavour and version.
* language packages – ``POST /v1/query`` with ecosystem, name and installed version; the advisory
  that names the CVE gives the fixed versions, and the first one above the installed version wins.

What is sent: CVE ids, package names, ecosystems and versions. Nothing about hosts.
The collector hands the source what to ask (``asks``); the answers become ``FetchResult.fixes``.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from waldo.sources.base import BaseSource, FetchResult, FleetFix, SourceParseError, SourceState
from waldo.sources.http import FetchError

DEFAULT_URL = "https://api.osv.dev/v1"
MAX_RECORDS = 300  # distribution records per run
MAX_QUERIES = 200  # language package queries per run
MAX_PAGES = 5
LANGUAGE = {
    "pypi": "PyPI", "python": "PyPI", "npm": "npm", "node": "npm", "gem": "RubyGems",
    "cargo": "crates.io", "nuget": "NuGet", "maven": "Maven", "go": "Go", "composer": "Packagist",
}  # fmt: skip
KERNEL_BINARY = re.compile(
    r"^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|buildinfo)(?:-unsigned)?"
    r"-\d+\.\d+\.\d+-\d+-(?P<flavour>[a-z0-9-]+)$"
)
KERNEL_META = re.compile(
    r"^linux-(?:image-|headers-|modules-|tools-)?(?P<flavour>generic|lowlatency|aws|azure|gcp|gke|oracle"
    r"|kvm|ibm|nvidia|oem|raspi)(?:-hwe-\d+\.\d+)?(?:-\d+\.\d+)?$"
)
GENERIC = {"generic", "lowlatency", "generic-64k", "generic-lpae"}


@dataclass(frozen=True)
class OsvAsk:
    cve: str
    package: str
    version: str
    ecosystem: str  # "Ubuntu:22.04:LTS", "Debian:12", "PyPI", …


def ecosystem_for(package_type: str | None, os: str | None) -> str | None:
    """The OSV ecosystem of a fleet package; None where OSV cannot answer (rpm, Windows, …)."""
    kind = (package_type or "").lower()
    if kind in LANGUAGE:
        return LANGUAGE[kind]
    if kind != "deb" or not os:
        return None
    if m := re.search(r"Ubuntu (\d{2}\.\d{2})", os):
        return f"Ubuntu:{m[1]}:LTS" if "LTS" in os else f"Ubuntu:{m[1]}"
    if m := re.search(r"Debian GNU/Linux (\d+)", os):
        return f"Debian:{m[1]}"
    return None


def version_key(version: str) -> list[tuple[int, int | str]]:
    """A rough ordering for versions of any ecosystem: numbers as numbers, a release above its
    pre-releases (1.0rc1 < 1.0), Debian's tilde below everything (1.0~22.04 < 1.0), the epoch dropped."""
    plain = re.sub(r"^\d+:", "", version.lower())
    key: list[tuple[int, int | str]] = []
    for part in re.findall(r"\d+|[a-z]+|~", plain):
        key.append((-1, "") if part == "~" else (2, int(part)) if part.isdigit() else (0, part))
    return [*key, (1, "")]


def pick_fixed(installed: str, fixed: Iterable[str]) -> str | None:
    """The first fixed version above the installed one (several branches: the installed one's)."""
    above = [f for f in fixed if version_key(f) > version_key(installed)]
    return min(above, key=version_key) if above else None


def _major_minor(version: str) -> str:
    numbers = re.findall(r"\d+", re.sub(r"^\d+:", "", version))
    return ".".join(numbers[:2])


def source_names(binary: str, version: str, ecosystem: str) -> tuple[list[str], str | None]:
    """Source package names to look for, best first, and the kernel series ("6.8") for a kernel."""
    m = KERNEL_BINARY.match(binary) or KERNEL_META.match(binary)
    if not m and binary != "linux":
        return [binary], None
    series = _major_minor(version)
    if ecosystem.startswith("Debian"):
        return ["linux"], series
    flavour = m["flavour"] if m else "generic"
    if flavour in GENERIC:
        return [f"linux-hwe-{series}", "linux-hwe", "linux"], series
    base = flavour.removesuffix("-64k")
    return [f"linux-{base}-{series}", f"linux-{base}", "linux"], series


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _package(affected: dict[str, Any]) -> tuple[str, str]:
    package = affected.get("package")
    if not isinstance(package, dict):
        return "", ""
    return str(package.get("ecosystem") or ""), str(package.get("name") or "")


def _fixed_events(affected: dict[str, Any]) -> list[str]:
    return [
        str(event["fixed"])
        for rng in _dicts(affected.get("ranges"))
        for event in _dicts(rng.get("events"))
        if event.get("fixed")
    ]


def _ecosystems(ecosystem: str) -> list[str]:
    if m := re.match(r"Ubuntu:(\d{2}\.\d{2}):LTS$", ecosystem):
        return [ecosystem, f"Ubuntu:Pro:{m[1]}:LTS"]
    return [ecosystem]


def distro_fix(record: dict[str, Any] | None, ask: OsvAsk) -> FleetFix:
    """The answer of a distribution's CVE record for one installed binary package."""
    unknown = FleetFix(ask.cve, ask.package, ask.version, "unknown")
    if not record:
        return unknown
    by_name: dict[str, dict[str, Any]] = {}
    for eco in reversed(_ecosystems(ask.ecosystem)):  # the plain release wins over Pro
        for affected in _dicts(record.get("affected")):
            ecosystem, name = _package(affected)
            if ecosystem == eco and name:
                by_name[name] = affected
    names, series = source_names(ask.package, ask.version, ask.ecosystem)
    advisory = str(record.get("id") or "") or None
    for name in names:
        entry = by_name.get(name)
        if entry is None:
            continue
        fixed = _fixed_events(entry)
        if series:  # a kernel: the fix must be of the installed series
            fixed = [f for f in fixed if _major_minor(f) == series]
            if not fixed and _fixed_events(entry):
                continue
        if not fixed:
            return FleetFix(ask.cve, ask.package, ask.version, "unfixed", advisory=advisory)
        best = pick_fixed(ask.version, fixed) or max(fixed, key=version_key)
        return FleetFix(ask.cve, ask.package, ask.version, "fixed", best, advisory)
    return unknown


def language_fix(vulns: Sequence[dict[str, Any]], ask: OsvAsk) -> FleetFix:
    """The answer for one CVE among the advisories OSV returned for a language package."""
    for vuln in vulns:
        aliases = vuln.get("aliases")
        names = {str(vuln.get("id") or ""), *(str(a) for a in (aliases if isinstance(aliases, list) else []))}
        if ask.cve not in names:
            continue
        wanted = (ask.ecosystem, ask.package.lower())
        fixed = [
            f
            for affected in _dicts(vuln.get("affected"))
            if (_package(affected)[0], _package(affected)[1].lower()) == wanted
            for f in _fixed_events(affected)
        ]
        advisory = str(vuln.get("id") or "") or None
        if not fixed:
            return FleetFix(ask.cve, ask.package, ask.version, "unfixed", advisory=advisory)
        best = pick_fixed(ask.version, fixed)
        if best:
            return FleetFix(ask.cve, ask.package, ask.version, "fixed", best, advisory)
    return FleetFix(ask.cve, ask.package, ask.version, "unknown")


def _prefix(ecosystem: str) -> str:
    return "UBUNTU" if ecosystem.startswith("Ubuntu") else "DEBIAN"


class OsvSource(BaseSource):
    type = "osv"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.asks: list[OsvAsk] = []
        self.pause = 0.05

    @property
    def base(self) -> str:
        return str(self.config.urls[0]).rstrip("/") if self.config.urls else DEFAULT_URL

    def _json(self, response: httpx.Response, what: str) -> Any:
        try:
            return response.json()
        except ValueError:
            raise SourceParseError(f"OSV {what}: not JSON") from None

    def _record(self, client: httpx.Client, ident: str) -> dict[str, Any] | None:
        try:
            r = client.get(f"{self.base}/vulns/{ident}", timeout=30.0)
            if r.status_code == 404:
                return None
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise FetchError([f"OSV: HTTP {exc.response.status_code}"]) from None
        except httpx.HTTPError as exc:
            raise FetchError([f"OSV: {type(exc).__name__}"]) from None
        data = self._json(r, ident)
        if not isinstance(data, dict):
            raise SourceParseError(f"OSV {ident}: not an object")
        return data

    def _query(self, client: httpx.Client, ask: OsvAsk) -> list[dict[str, Any]]:
        body: dict[str, Any] = {"package": {"name": ask.package, "ecosystem": ask.ecosystem},
                                "version": ask.version}  # fmt: skip
        vulns: list[dict[str, Any]] = []
        for _ in range(MAX_PAGES):
            try:
                r = client.post(f"{self.base}/query", json=body, timeout=60.0)
                r.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise FetchError([f"OSV query: HTTP {exc.response.status_code}"]) from None
            except httpx.HTTPError as exc:
                raise FetchError([f"OSV query: {type(exc).__name__}"]) from None
            data = self._json(r, "query")
            if not isinstance(data, dict):
                raise SourceParseError("OSV query: not an object")
            vulns += _dicts(data.get("vulns"))
            token = data.get("next_page_token")
            if not token or not isinstance(token, str):
                break
            body["page_token"] = token
        return vulns

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        distro: dict[str, list[OsvAsk]] = {}
        language: dict[tuple[str, str, str], list[OsvAsk]] = {}
        for ask in self.asks:
            if ask.ecosystem.startswith(("Ubuntu", "Debian")):
                distro.setdefault(f"{_prefix(ask.ecosystem)}-{ask.cve}", []).append(ask)
            else:
                language.setdefault((ask.ecosystem, ask.package, ask.version), []).append(ask)
        fixes: list[FleetFix] = []
        for ident, asks in list(distro.items())[:MAX_RECORDS]:
            record = self._record(client, ident)
            fixes += [distro_fix(record, ask) for ask in asks]
            time.sleep(self.pause)
        for asks in list(language.values())[:MAX_QUERIES]:
            vulns = self._query(client, asks[0])
            fixes += [language_fix(vulns, ask) for ask in asks]
            time.sleep(self.pause)
        found = sum(f.state == "fixed" for f in fixes)
        waiting = sum(f.state == "unfixed" for f in fixes)
        left = max(0, len(distro) - MAX_RECORDS) + max(0, len(language) - MAX_QUERIES)
        return FetchResult(
            state=state,
            url=self.base,
            fixes=fixes,
            notes=[f"{len(fixes)} detections asked: {found} fixed, {waiting} no fix yet"
                   + (f"; {left} left for the next run" if left else "")],
        )  # fmt: skip
