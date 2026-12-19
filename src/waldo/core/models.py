"""Core domain models shared by every pipeline stage (see docs/ARCHITECTURE.md §4).

``core`` depends on nothing else in Waldo; sources, enrichers and channels depend on ``core``.
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from enum import IntEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Level(IntEnum):
    """Ordered severity. DROP means "do not record a finding"."""

    DROP = 0
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


EventKind = Literal["vuln", "advisory", "news", "intel", "release"]
ExploitMaturity = Literal["none", "poc", "weaponized", "exploited"]
RefType = Literal["advisory", "patch", "poc", "exploit", "scanner", "writeup", "news", "mitigation", "other"]
MatchHow = Literal["cpe", "purl", "alias"]
VersionVerdict = Literal["affected", "not_affected", "unknown"]
FindingState = Literal["new", "notified", "updated", "acked", "muted"]
Domain = Literal["security", "release"]

EXPLOIT_ORDER: dict[ExploitMaturity, int] = {"none": 0, "poc": 1, "weaponized": 2, "exploited": 3}


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class KevFacts(Model):
    """What the CISA KEV catalog says about a CVE."""

    date_added: date
    due_date: date | None = None
    ransomware: bool = False
    required_action: str | None = None
    vulnerability_name: str | None = None
    cwes: list[str] = []


class CvssScore(Model):
    """One CVSS score and who gave it (``cna``, ``adp:CISA-ADP``, ``nvd``, ...)."""

    source: str
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    score: float = Field(ge=0, le=10)
    vector: str | None = None
    severity: str | None = None


class VersionRange(Model):
    """CVE JSON 5 version entry: ``version`` up to ``less_than`` / ``less_than_or_equal``."""

    version: str | None = None
    status: Literal["affected", "unaffected", "unknown"] = "unknown"
    less_than: str | None = None
    less_than_or_equal: str | None = None
    version_type: str | None = None


class Affected(Model):
    vendor: str | None = None
    product: str | None = None
    package: str | None = None
    purl: str | None = None
    cpes: list[str] = []
    default_status: str | None = None
    versions: list[VersionRange] = []


class Event(Model):
    """One item as reported by one source, normalized."""

    source_id: str
    guid: str
    kind: EventKind
    title: str
    url: str | None = None
    published_at: datetime | None = None
    ids: list[str] = []
    cpes: list[str] = []
    purls: list[str] = []
    versions: dict[str, list[str]] = {}
    summary: str | None = None
    vendor: str | None = None
    product: str | None = None
    kev: KevFacts | None = None
    cvss: list[CvssScore] = []
    affected: list[Affected] = []
    ssvc: dict[str, str] = {}  # CISA ADP SSVC: Exploitation, Automatable, Technical Impact
    cwes: list[str] = []
    references: list[Reference] = []

    @property
    def id(self) -> str:
        return hashlib.sha256(f"{self.source_id}\x00{self.guid}".encode()).hexdigest()

    def content_hash(self) -> str:
        """Hash of everything the source said; a change means the source updated the item."""
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


class Reference(Model):
    url: str
    type: RefType = "other"
    source_id: str
    title: str | None = None
    stars: int | None = None
    verified: bool = False


def threat_fingerprint(
    kev: bool, epss: float | None, cvss: float | None, exploit_maturity: str, ransomware: bool
) -> str:
    """EPSS counts in whole percent, so daily noise in the third decimal does not re-score."""
    epss_bucket = None if epss is None else round(epss, 2)
    parts = (bool(kev), epss_bucket, cvss, exploit_maturity, bool(ransomware))
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:16]


class Threat(Model):
    """One real-world threat, merged from every event that mentions any of its identifiers."""

    key: str
    aliases: list[str] = []
    title: str
    summary: str | None = None
    published_at: datetime | None = None
    ssvc_exploitation: str | None = None
    cvss: float | None = Field(default=None, ge=0, le=10)
    cvss_source: str | None = None
    epss: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    kev: bool = False
    kev_added_at: datetime | None = None
    ransomware: bool = False
    exploit_maturity: ExploitMaturity = "none"
    references: list[Reference] = []

    def fingerprint(self) -> str:
        """Hash of decision-relevant fields; a change may trigger re-scoring and escalation."""
        return threat_fingerprint(self.kev, self.epss, self.cvss, self.exploit_maturity, self.ransomware)


class Match(Model):
    threat_key: str
    watch_id: str
    how: MatchHow
    version_verdict: VersionVerdict = "unknown"
    evidence: str


class Finding(Model):
    threat_key: str
    watch_id: str
    domain: Domain
    level: Level
    reasons: list[str] = []
    state: FindingState = "new"
    notified_level: Level | None = None


Event.model_rebuild()
