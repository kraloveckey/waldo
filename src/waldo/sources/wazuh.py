"""Wazuh: what the fleet's vulnerability detector found, from the Wazuh indexer (ADR-034).

Read-only, one index pattern: ``wazuh-states-vulnerabilities-*`` (Wazuh 4.8+), one document per
agent, package and CVE. A real fleet has a million of them, so nothing reads the whole index:

* the indexer counts – agents, CVEs, detections, and the most widespread vulnerable packages
  (aggregations, one request);
* documents are read only for the CVEs Waldo has a signal for (KEV, exploitation, public exploit,
  EPSS above the threshold) – the ``focus`` the collector sets before each run – with the scroll
  API and only the fields Waldo uses.

Credentials come from ``auth.user``/``auth.password``: an indexer user that can only read that
index pattern. The indexer has its own CA: give ``ca_file``, or ``verify_tls: false`` in a lab.
"""

from __future__ import annotations

import contextlib
import json
import re
import ssl
from collections.abc import Iterator
from typing import Any

import httpx

from waldo.sources.base import (
    BaseSource,
    FetchResult,
    FleetPackageStat,
    FleetSnapshot,
    FleetVuln,
    SourceParseError,
    SourceState,
)
from waldo.sources.http import FetchError
from waldo.tunnel import for_source

VULNS = "wazuh-states-vulnerabilities-*"
SYSTEM = "wazuh-states-inventory-system-*"  # optional: the running kernel per agent
PACKAGES = "wazuh-states-inventory-packages-*"  # optional: installed versions (ADR-039)
KERNEL_PACKAGE_RE = re.compile(r"^linux-(?:image|modules)-(?:unsigned-|extra-)?(\d+\.\d+\S*)$")
RPM_KERNELS = {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra"}
PAGE = 5000
CHUNK = 10_000  # CVEs per terms query (the indexer's limit is 65 536)
TOP_PACKAGES = 500
DEFAULT_MAX_RECORDS = 500_000
SCROLL = "2m"
FIELDS = [
    "agent.id", "agent.name", "host.os.full", "host.os.name", "package.name", "package.version",
    "package.type", "vulnerability.id", "vulnerability.severity", "vulnerability.score.base",
    "vulnerability.scanner.condition", "vulnerability.detected_at",
]  # fmt: skip
FIXED_RE = re.compile(r"less than\s+(\S+)", re.I)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class WazuhError(SourceParseError):
    pass


def _get(doc: dict[str, Any], path: str) -> Any:
    value: Any = doc
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def to_vuln(doc: dict[str, Any]) -> FleetVuln | None:
    cve = _get(doc, "vulnerability.id")
    agent = _get(doc, "agent.id")
    package = _get(doc, "package.name")
    if not (isinstance(cve, str) and CVE_RE.match(cve) and agent and package):
        return None
    condition = _get(doc, "vulnerability.scanner.condition") or ""
    fixed = FIXED_RE.search(condition)
    score = _get(doc, "vulnerability.score.base")
    return FleetVuln(
        agent_id=str(agent),
        agent_name=str(_get(doc, "agent.name") or agent),
        os=_get(doc, "host.os.full") or _get(doc, "host.os.name"),
        cve=cve,
        package=str(package),
        version=str(_get(doc, "package.version") or ""),
        package_type=_get(doc, "package.type"),
        severity=_get(doc, "vulnerability.severity"),
        score=float(score) if isinstance(score, int | float) else None,
        fixed_in=fixed[1] if fixed else None,
        detected_at=_get(doc, "vulnerability.detected_at"),
    )


def _check(response: httpx.Response, what: str) -> dict[str, Any] | None:
    """The JSON body; None for a missing index (no agent reported yet)."""
    if response.status_code == 404:
        return None
    if response.status_code in (401, 403):
        raise WazuhError(f"{what}: HTTP {response.status_code} – check the indexer user and its role")
    if response.status_code != 200:
        # the indexer's own reason (a mapping problem, a bad query) – never the request
        reason = ""
        with contextlib.suppress(json.JSONDecodeError, AttributeError, TypeError):
            reason = ": " + str(response.json()["error"]["root_cause"][0]["reason"])[:200]
        raise WazuhError(f"{what}: HTTP {response.status_code}{reason}")
    try:
        body: dict[str, Any] = response.json()
    except json.JSONDecodeError as exc:
        raise WazuhError(f"{what}: not JSON: {exc}") from exc
    return body


def scroll(
    client: httpx.Client,
    base: str,
    index: str,
    query: dict[str, Any],
    limit: int,
    fields: list[str] = FIELDS,
) -> Iterator[dict[str, Any]]:
    """Every matching document, a page at a time, only the fields given; the scroll is always cleared."""
    body = {"size": PAGE, "query": query, "_source": fields}
    response = client.post(f"{base}/{index}/_search", params={"scroll": SCROLL}, json=body)
    scroll_id: str | None = None
    read = 0
    try:
        while True:
            page = _check(response, index)
            if page is None:
                return
            scroll_id = page.get("_scroll_id") or scroll_id
            hits = (page.get("hits") or {}).get("hits") or []
            if not hits:
                return
            for hit in hits:
                if isinstance(hit, dict) and isinstance(hit.get("_source"), dict):
                    yield hit["_source"]
            read += len(hits)
            if read >= limit:
                raise WazuhError(f"{index}: more than {limit} documents; raise max_records")
            response = client.post(f"{base}/_search/scroll", json={"scroll": SCROLL, "scroll_id": scroll_id})
    finally:
        if scroll_id:
            with contextlib.suppress(httpx.HTTPError):
                client.request("DELETE", f"{base}/_search/scroll", json={"scroll_id": scroll_id})


STATS_QUERY: dict[str, Any] = {
    "size": 0,
    "track_total_hits": True,
    "aggs": {
        "agents": {"cardinality": {"field": "agent.id"}},
        "cves": {"cardinality": {"field": "vulnerability.id", "precision_threshold": 40000}},
        "packages": {
            "terms": {"field": "package.name", "size": TOP_PACKAGES, "order": {"hosts": "desc"}},
            "aggs": {
                "hosts": {"cardinality": {"field": "agent.id"}},
                "cves": {"cardinality": {"field": "vulnerability.id"}},
                "worst": {"max": {"field": "vulnerability.score.base"}},
                "type": {"terms": {"field": "package.type", "size": 1}},
            },
        },
    },
}


def read_stats(client: httpx.Client, base: str) -> tuple[int, int, int, list[FleetPackageStat]]:
    """(agents, CVEs, detections, packages) counted by the indexer."""
    body = _check(client.post(f"{base}/{VULNS}/_search", json=STATS_QUERY), VULNS)
    if body is None:
        return 0, 0, 0, []
    aggs = body.get("aggregations") or {}
    total = (body.get("hits") or {}).get("total") or {}
    packages = []
    for bucket in (aggs.get("packages") or {}).get("buckets") or []:
        types = (bucket.get("type") or {}).get("buckets") or []
        packages.append(FleetPackageStat(
            name=str(bucket["key"]), package_type=types[0]["key"] if types else None,
            hosts=int(bucket["hosts"]["value"]), cves=int(bucket["cves"]["value"]),
            worst=bucket["worst"]["value"],
        ))  # fmt: skip
    return (
        int((aggs.get("agents") or {}).get("value") or 0),
        int((aggs.get("cves") or {}).get("value") or 0),
        int(total.get("value") or 0) if isinstance(total, dict) else int(total),
        packages,
    )


def tls_context(ca_file: str | None, verify: bool) -> ssl.SSLContext | bool:
    """TLS for the indexer. Its CA, made by wazuh-certs-tool, has no keyUsage extension, which
    Python 3.13+ rejects by default (VERIFY_X509_STRICT). The chain and the host name are still
    verified; only that strict RFC 5280 check is relaxed, and only for this CA."""
    if not verify:  # verify_tls: false wins over ca_file
        return False
    if not ca_file:
        return True
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except FileNotFoundError:
        raise WazuhError(f"ca_file not found: {ca_file}") from None
    except ssl.SSLError as exc:
        raise WazuhError(f"ca_file {ca_file} is not a PEM certificate: {exc.reason}") from None
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def read_kernels(client: httpx.Client, base: str) -> dict[str, str] | None:
    """agent id → running kernel release (uname -r); None without read access to the index."""
    fields = ["agent.id", "host.os.kernel.release"]
    try:
        docs = list(scroll(client, base, SYSTEM, {"match_all": {}}, 100_000, fields))
    except WazuhError:
        return None  # the role does not cover the index: kernels are not filtered
    out = {}
    for doc in docs:
        agent, release = _get(doc, "agent.id"), _get(doc, "host.os.kernel.release")
        if agent and isinstance(release, str) and release:
            out[str(agent)] = release
    return out


LANGUAGE_TYPES = {"pypi", "npm", "gem", "composer", "cargo", "nuget", "maven", "go", "jar", "python", "node"}


def package_key(name: str, package_type: Any) -> str:
    """A language package keeps its ecosystem in the name (pypi:redis is the Redis client, not the
    server; npm:@types/node is not Node.js), so it maps to a watch item only when listed by that
    name in ``match.packages``."""
    kind = str(package_type or "").lower()
    return f"{kind}:{name}" if kind in LANGUAGE_TYPES else name


def read_versions(client: httpx.Client, base: str, limit: int = 200_000) -> list[tuple[str, str, int]] | None:
    """Every (package, version) on the fleet with its host count, counted by the indexer
    (a composite aggregation, paged); None without read access to the inventory."""
    out: list[tuple[str, str, int]] = []
    after: dict[str, Any] | None = None
    while True:
        sources = [{"name": {"terms": {"field": "package.name"}}},
                   {"version": {"terms": {"field": "package.version"}}},
                   {"type": {"terms": {"field": "package.type", "missing_bucket": True}}}]  # fmt: skip
        composite: dict[str, Any] = {"size": 5000, "sources": sources}
        if after:
            composite["after"] = after
        hosts = {"hosts": {"cardinality": {"field": "agent.id"}}}
        query = {"size": 0, "aggs": {"pv": {"composite": composite, "aggs": hosts}}}
        try:
            body = _check(client.post(f"{base}/{PACKAGES}/_search", json=query), PACKAGES)
        except WazuhError as exc:
            if "HTTP 40" in str(exc) and "HTTP 400" not in str(exc):
                return None  # no access: versions stay unknown
            raise
        if body is None:
            return None
        agg = (body.get("aggregations") or {}).get("pv") or {}
        for bucket in agg.get("buckets") or []:
            k = bucket["key"]
            out.append(
                (package_key(str(k["name"]), k.get("type")), str(k["version"]), int(bucket["hosts"]["value"]))
            )
        after = agg.get("after_key")
        if not after or not agg.get("buckets") or len(out) >= limit:
            return out


def inactive_kernel(package: str, version: str, release: str | None) -> bool:
    """An installed kernel that is not running. Wazuh evaluates every installed kernel package, so
    old kernels left after upgrades multiply the detections; they are not exploitable until booted.
    Meta-packages (linux-aws, linux-image-generic) follow the newest kernel and are kept."""
    if not release:
        return False
    deb = KERNEL_PACKAGE_RE.match(package)
    if deb:
        return deb[1] != release
    if package in RPM_KERNELS:
        return not release.startswith(version.split(":")[-1])
    return False


class WazuhSource(BaseSource):
    type = "wazuh"
    # the CVEs to read documents for; the collector sets it from Waldo's signals before a run
    focus: list[str] | None = None

    def _client(self) -> httpx.Client:
        user = self.config.auth.get("user")
        password = self.config.auth.get("password")
        if user is None or password is None or not user.get_secret_value():
            raise WazuhError("auth.user and auth.password are required (an indexer user with read access)")
        return httpx.Client(
            auth=(user.get_secret_value(), password.get_secret_value()),
            verify=tls_context(self.config.ca_file, self.config.verify_tls),
            timeout=httpx.Timeout(120.0, connect=10.0),
            headers={"Content-Type": "application/json", "User-Agent": "waldo"},
        )

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        # the shared client is not used: the indexer needs its own CA and credentials
        del client
        base = str(self.config.urls[0]).rstrip("/")
        limit = self.config.max_records or DEFAULT_MAX_RECORDS
        focus = sorted(set(self.focus or []))
        vulns: list[FleetVuln] = []
        try:
            with for_source(self.config), self._client() as own:
                agents, cves, detections, packages = read_stats(own, base)
                kernels = read_kernels(own, base)
                versions = read_versions(own, base)
                for i in range(0, len(focus), CHUNK):
                    query = {"bool": {"filter": [{"terms": {"vulnerability.id": focus[i : i + CHUNK]}}]}}
                    vulns += [v for d in scroll(own, base, VULNS, query, limit) if (v := to_vuln(d))]
        except httpx.HTTPError as exc:
            # never echo the request: it carries the credentials
            # the exception text is the socket's reason ("Connection refused"), never the request
            detail = " ".join(str(exc).split())[:160]
            raise FetchError(
                [f"cannot reach the indexer at {base}: {type(exc).__name__}: {detail}"]
            ) from None
        for v in vulns:
            v.inactive_kernel = inactive_kernel(v.package, v.version, (kernels or {}).get(v.agent_id))
        idle = sum(v.inactive_kernel for v in vulns)
        notes = [
            f"{agents} agents, {cves} CVEs, {detections} detections",
            f"{len(vulns)} detections of {len({v.cve for v in vulns})} CVEs with a signal"
            f" (of {len(focus)} watched)",
            f"{idle} of them in installed kernels that are not running (left out)"
            if kernels is not None
            else f"running kernels unknown (no read access to {SYSTEM}): every installed kernel counts",
            f"{len(versions)} package versions in the inventory"
            if versions is not None
            else f"installed versions unknown (no read access to {PACKAGES})",
        ]
        snapshot = FleetSnapshot(vulns, packages, agents=agents, cves=cves, detections=detections,
                                 kernels_known=kernels is not None, versions=versions)  # fmt: skip
        return FetchResult(state=state, url=base, notes=notes, fleet=snapshot)
