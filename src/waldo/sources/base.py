"""Source plugin interface.

A source turns one configured feed into normalized :class:`~waldo.core.models.Event` objects.
It never touches the database: the collector passes in the previous state and stores the result.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar

import httpx

from waldo.config.schema import Source as SourceConfig
from waldo.core.models import Event


@dataclass(frozen=True)
class SourceState:
    """What the collector remembers between runs (table ``sources_state``)."""

    cursor: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    last_url: str | None = None


@dataclass
class FleetFix:
    """OSV's answer for one fleet detection (ADR-070): fixed in a version, not fixed yet, or unknown."""

    cve: str
    package: str
    version: str
    state: str  # fixed | unfixed | unknown
    fixed: str | None = None
    advisory: str | None = None


@dataclass
class FleetVuln:
    agent_id: str
    agent_name: str
    os: str | None
    cve: str
    package: str
    version: str
    package_type: str | None
    severity: str | None
    score: float | None
    fixed_in: str | None
    detected_at: str | None
    # an installed kernel package that is not the running kernel (ADR-036)
    inactive_kernel: bool = False


@dataclass
class FleetPackageStat:
    """A package across the fleet, counted by the indexer (an aggregation, not documents)."""

    name: str
    package_type: str | None
    hosts: int
    cves: int
    worst: float | None


@dataclass
class FleetSnapshot:
    # detections of the CVEs Waldo has a signal for (the focus); not the whole index
    vulns: list[FleetVuln]
    packages: list[FleetPackageStat]  # the most widespread vulnerable packages
    agents: int  # agents with at least one detection
    cves: int  # distinct CVEs on the fleet (approximate above 40 000)
    detections: int  # documents in the index: (agent, package, CVE) pairs
    kernels_known: bool = False  # running kernels were read (inventory-system access)
    # (package, version, hosts) across the fleet; None: no access to the package inventory
    versions: list[tuple[str, str, int]] | None = None


@dataclass
class FetchResult:
    events: list[Event] = field(default_factory=list)
    state: SourceState = field(default_factory=SourceState)
    not_modified: bool = False
    url: str | None = None
    notes: list[str] = field(default_factory=list)  # non-fatal parse problems, shown in check-sources
    # enrichment sources (role: enrich) return data for known threats instead of events:
    # EPSS – CVE → (score, percentile)
    scores: dict[str, tuple[float, float]] | None = None
    # fleet sources (role: fleet) return the current inventory snapshot (ADR-034)
    fleet: FleetSnapshot | None = None
    # the source stopped at its per-run cap and more history follows next run; until it catches up
    # its runs count as history (seed), like a first run (ADR-026, ADR-029)
    backlog: bool = False
    # OSV (role: enrich) answers which version fixes a fleet detection (ADR-070)
    fixes: list[FleetFix] | None = None


class SourceParseError(ValueError):
    """The feed answered but its content is not what the parser expects."""


class BaseSource(ABC):
    """Subclasses set ``type`` (matching ``sources.yaml``) and implement :meth:`fetch`."""

    type: ClassVar[str]

    def __init__(self, config: SourceConfig) -> None:
        self.config = config

    @property
    def id(self) -> str:
        return self.config.id

    @abstractmethod
    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        """Fetch and parse. Raise ``FetchError`` / ``SourceParseError`` on failure."""
