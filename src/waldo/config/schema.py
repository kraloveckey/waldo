"""Pydantic schemas for the four configuration files.

All models forbid unknown keys: a typo such as ``alises:`` is an error, not a silent no-op.
Cross-file checks (routes → channels, item channel overrides) live in ``loader.py``.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

from waldo.core.models import Level
from waldo.cron import parse as parse_cron
from waldo.expr import Expr, ExprError, compile_expr

# ---------------------------------------------------------------- common types


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)


def _level(value: Any) -> Level:
    if isinstance(value, Level):
        return value
    if isinstance(value, str) and value.upper() in Level.__members__:
        return Level[value.upper()]
    raise ValueError(f"unknown level {value!r}; expected one of {', '.join(Level.__members__)}")


LevelField = Annotated[Level, BeforeValidator(_level)]

_DURATION_RE = re.compile(r"^(\d+)\s*([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def _duration(value: Any) -> timedelta:
    if isinstance(value, timedelta):
        return value
    match = _DURATION_RE.match(str(value).strip())
    if not match:
        raise ValueError(f"invalid duration {value!r}; use e.g. 30m, 6h, 7d")
    amount = int(match.group(1))
    if amount <= 0:
        raise ValueError("duration must be positive")
    return timedelta(**{_UNITS[match.group(2)]: amount})


Duration = Annotated[timedelta, BeforeValidator(_duration)]


def _regex(value: str) -> str:
    try:
        re.compile(value, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"invalid regex {value!r}: {exc}") from None
    return value


Regex = Annotated[str, AfterValidator(_regex)]

Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
HttpUrl = Annotated[str, Field(pattern=r"^https://\S+$")]
GithubRepo = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")]
Cpe = Annotated[str, Field(pattern=r"^[a-z0-9_.\-!~%]+:[a-z0-9_.\-!~%]+$")]
Purl = Annotated[str, Field(pattern=r"^pkg:[a-z0-9.+-]+/\S+$")]
HHMM = Annotated[str, Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]


def _cron(value: str) -> str:
    parse_cron(value)
    return value


Cron = Annotated[str, AfterValidator(_cron)]

# ---------------------------------------------------------------- watchlist

Category = Literal["identity", "service", "os", "network", "tool", "library", "saas", "desktop"]
Criticality = Literal["crown_jewel", "high", "normal", "low"]
Exposure = Literal["internet", "internal", "desktop"]
ReleaseKind = Literal["major", "minor", "patch", "security"]


class WatchMatch(Strict):
    cpe: list[Cpe] = []
    purl: list[Purl] = []
    aliases: list[Regex] = []
    exclude: list[Regex] = []
    # Vendor names as advisories spell them. For records that name their vendor/product, the
    # title/summary alias layer only applies when the record's vendor is one of these (ADR-021).
    vendors: list[str] = []
    # package names in the Wazuh inventory that are this item, when the name or alias does not
    # say it exactly (docker-ce, docker-ce-cli): their installed versions are compared (ADR-039)
    packages: list[str] = []

    @model_validator(mode="after")
    def _not_empty(self) -> WatchMatch:
        if not (self.cpe or self.purl or self.aliases or self.packages):
            raise ValueError("match needs at least one of cpe, purl, aliases, packages")
        return self


class VersionProbe(Strict):
    """Ask the service its version over HTTP (ADR-042): a header (X-Jenkins), a JSON field
    (Grafana /api/health → version) or a regex on the body. GET only, no credentials."""

    url: HttpUrl
    header: str | None = None
    json_path: str | None = None  # dotted: "version", "systemInfo.version"
    regex: Regex | None = None  # the first group is the version
    verify_tls: bool = True
    ca_file: str | None = None

    @model_validator(mode="after")
    def _one_way(self) -> VersionProbe:
        if not (self.header or self.json_path or self.regex):
            raise ValueError("a probe needs header, json_path or regex")
        return self


class Deployed(Strict):
    version: str | None = None  # written by hand; a probe's answer wins when it has one
    probe: VersionProbe | None = None


class WebRelease(Strict):
    url: HttpUrl
    version_re: Regex

    @field_validator("version_re")
    @classmethod
    def _one_group(cls, value: str) -> str:
        if re.compile(value).groups < 1:
            raise ValueError("version_re needs a capture group around the version")
        return value


class Releases(Strict):
    github: GithubRepo | None = None
    dockerhub: str | None = None
    web: WebRelease | None = None
    notify: list[ReleaseKind] = ["major", "minor", "patch", "security"]
    include_prerelease: bool = False

    @model_validator(mode="after")
    def _has_provider(self) -> Releases:
        if not (self.github or self.dockerhub or self.web):
            raise ValueError("releases needs a provider: github, dockerhub or web")
        return self


class ItemRules(Strict):
    dependency_low: bool = False
    hot_re: Regex | None = None


class WatchDefaults(Strict):
    criticality: Criticality = "normal"
    exposure: Exposure = "internal"


class WatchItem(Strict):
    id: Slug
    name: str = Field(min_length=1)
    category: Category
    criticality: Criticality | None = None
    exposure: Exposure | None = None
    active: bool = True
    owner: str | None = None
    match: WatchMatch
    deployed: Deployed | None = None
    releases: Releases | None = None
    eol: Slug | None = None
    eol_cycles: list[str] = []
    channels: list[str] = []
    batch: bool = False
    rules: ItemRules | None = None

    @model_validator(mode="after")
    def _eol_cycles_need_slug(self) -> WatchItem:
        if self.eol_cycles and not self.eol:
            raise ValueError("eol_cycles set without eol (endoflife.date slug)")
        return self


class Watchlist(Strict):
    defaults: WatchDefaults = WatchDefaults()
    items: list[WatchItem] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> Watchlist:
        seen: set[str] = set()
        for item in self.items:
            if item.id in seen:
                raise ValueError(f"duplicate watch item id: {item.id}")
            seen.add(item.id)
        return self


# ---------------------------------------------------------------- sources

SourceType = Literal[
    "kev", "cvelist", "nvd", "ghsa", "osv", "epss", "rss", "html", "csaf",
    "poc_github", "poc_search", "exploitdb", "metasploit", "nuclei", "circl", "wazuh",
    "euvd", "vulncheck_kev", "sigma",
]  # fmt: skip
NEEDS_URLS = {"rss", "html", "csaf", "kev", "nvd", "epss", "osv", "circl", "wazuh"}
NEEDS_REPO = {"cvelist", "poc_github"}


class SshTunnel(Strict):
    """Open ``ssh -L`` only while the source runs (ADR-061). The source URL is the local end."""

    ssh_host: str = Field(pattern=r"^[A-Za-z0-9_.@][A-Za-z0-9_.@-]*$")  # a Host from ~/.ssh/config
    remote: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]+:\d{1,5}$")  # default 127.0.0.1:<port>


class Source(Strict):
    id: Slug
    type: SourceType
    tier: Literal["A", "B"]
    kind: Literal["vuln", "advisory", "news", "intel", "release", "fleet"]
    role: Literal["primary", "enrich", "fleet"] = "primary"
    active: bool = True
    # reachable only sometimes (an SSH tunnel, a VPN): failures are expected, they do not mark Waldo
    # down and doctor only warns. Default: true for wazuh, false for everything else (ADR-057).
    intermittent: bool | None = None
    group: str | None = None
    home: HttpUrl | None = None
    urls: list[HttpUrl] = []
    repo: GithubRepo | None = None
    interval: Duration | None = None
    max_entries: int | None = Field(default=None, gt=0)
    min_stars: int | None = Field(default=None, ge=0)
    link_re: Regex | None = None
    date_re: Regex | None = None
    backfill: Duration | None = None  # first run: how far back to read (cvelist)
    max_records: int | None = Field(default=None, gt=0)  # per run cap on fetched records (cvelist)
    max_mb: int | None = Field(default=None, gt=0, le=256)  # download cap for one document
    auth: dict[str, SecretStr] = {}
    # TLS for self-hosted services (the Wazuh indexer ships its own CA): a CA bundle path, or
    # verify_tls: false for a lab only
    ca_file: str | None = None
    verify_tls: bool = True
    tunnel: SshTunnel | None = None  # wazuh only: an SSH tunnel for the time of a run (ADR-061)

    @model_validator(mode="after")
    def _type_requirements(self) -> Source:
        if self.type in NEEDS_URLS and not self.urls:
            raise ValueError(f"source type {self.type!r} needs urls")
        if self.type in NEEDS_REPO and not self.repo:
            raise ValueError(f"source type {self.type!r} needs repo (owner/name)")
        if self.type == "html" and not self.link_re:
            raise ValueError("source type 'html' needs link_re")
        if (self.type == "wazuh") != (self.role == "fleet") or (self.role == "fleet") != (
            self.kind == "fleet"
        ):
            raise ValueError("source type 'wazuh' goes with kind: fleet and role: fleet, and only it")
        if self.tunnel is not None:
            if self.type != "wazuh":
                raise ValueError("tunnel is for the wazuh source only")
            url = urlsplit(str(self.urls[0]))
            if url.hostname not in ("127.0.0.1", "localhost") or url.port is None:
                raise ValueError("with a tunnel the url is its local end, e.g. https://127.0.0.1:9200")
        return self

    @property
    def is_intermittent(self) -> bool:
        return self.intermittent if self.intermittent is not None else self.type == "wazuh"


class ReleaseDefaults(Strict):
    interval: Duration = timedelta(hours=6)
    include_prerelease: bool = False
    auth: dict[str, SecretStr] = {}


class SourcesFile(Strict):
    sources: list[Source] = Field(min_length=1)
    release_defaults: ReleaseDefaults = ReleaseDefaults()

    @model_validator(mode="after")
    def _unique_ids(self) -> SourcesFile:
        ids = [s.id for s in self.sources]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate source id(s): {', '.join(dupes)}")
        return self


# ---------------------------------------------------------------- channels


class ChannelBase(Strict):
    id: Slug
    active: bool = True


class TelegramChannel(ChannelBase):
    type: Literal["telegram"]
    bot_token: SecretStr
    chat_id: str
    topics: dict[str, str] = {}
    silent_levels: list[LevelField] = []
    link_preview: bool = False
    # Done / Snooze / Mute buttons under single findings (ADR-037); the bot must be able to read
    # its updates (getUpdates, no webhook). actions_from: Telegram user ids allowed to press them;
    # empty: anyone in the chat.
    actions: bool = True
    actions_from: list[int] = []


class DiscordChannel(ChannelBase):
    """A webhook, or the Waldo bot (ADR-071): ``bot_token`` and ``channel_id`` send through the bot,
    which adds Done / Snooze / Mute buttons, replies under the first message and slash commands."""

    type: Literal["discord"]
    webhook_url: SecretStr | None = None
    bot_token: SecretStr | None = None
    channel_id: str | None = None
    # members with this role may use the bot's buttons and commands; unset: no buttons, no commands
    actions_role_id: str | None = None
    username: str = "Waldo"  # webhook only: a bot posts under its own name and avatar
    avatar_url: str | None = None
    # Only "none" is accepted: feed text must never be able to ping @everyone or roles.
    allowed_mentions: Literal["none"]
    role_mention_for: list[LevelField] = []
    role_id: str | None = None

    @model_validator(mode="after")
    def _role(self) -> DiscordChannel:
        if self.role_mention_for and self.role_id is None:
            raise ValueError("role_mention_for needs role_id")
        if self.webhook_url is None and (self.bot_token is None or self.channel_id is None):
            raise ValueError("set webhook_url, or bot_token and channel_id")
        if self.channel_id and not self.channel_id.isdigit() and not self.channel_id.startswith("${"):
            raise ValueError("channel_id is the numeric channel id (Developer Mode: Copy Channel ID)")
        return self

    @property
    def uses_bot(self) -> bool:
        return bool(self.bot_token and self.bot_token.get_secret_value() and self.channel_id)

    @property
    def webhook(self) -> str:
        return self.webhook_url.get_secret_value() if self.webhook_url else ""


class Smtp(Strict):
    host: str
    port: int = Field(gt=0, lt=65536)
    tls: Literal["starttls", "ssl", "none"]
    user: str | None = None
    password: SecretStr | None = None


class EmailChannel(ChannelBase):
    type: Literal["email"]
    smtp: Smtp
    from_: str = Field(alias="from")
    to: list[str] = Field(min_length=1)
    list_id: str | None = None
    logo: bool = True  # the Waldo logo above the text, attached inline (no remote image to load)


class GoogleChatChannel(ChannelBase):
    """A Google Chat space through an incoming webhook (ADR-079): the Telegram text in Chat markup,
    links as a list. No buttons: a webhook cannot receive clicks."""

    type: Literal["google_chat"]
    webhook_url: SecretStr
    # escalations and the later parts of a digest reply in the thread of the first message
    threads: bool = True

    @property
    def webhook(self) -> str:
        return self.webhook_url.get_secret_value()


class AppriseChannel(ChannelBase):
    type: Literal["apprise"]
    url: SecretStr


Channel = Annotated[
    TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel | AppriseChannel,
    Field(discriminator="type"),
]


class Heartbeat(Strict):
    uptime_kuma_push_url: SecretStr | None = None
    interval: Duration = timedelta(minutes=5)
    # push "down" when an active source has had no successful run for this long (a dead feed,
    # an expired API key, a closed tunnel); one failed run alone stays "up"
    source_stale_after: Duration = timedelta(hours=6)


class ChannelsFile(Strict):
    channels: list[Channel] = Field(min_length=1)
    heartbeat: Heartbeat = Heartbeat()

    @model_validator(mode="after")
    def _unique_ids(self) -> ChannelsFile:
        ids = [c.id for c in self.channels]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate channel id(s): {', '.join(dupes)}")
        return self

    def get(
        self, channel_id: str
    ) -> TelegramChannel | DiscordChannel | EmailChannel | GoogleChatChannel | AppriseChannel | None:
        return next((c for c in self.channels if c.id == channel_id), None)


# ---------------------------------------------------------------- rules

SECURITY_FIELDS = frozenset(
    {
        "matched", "kev", "exploited_text", "exploit_maturity", "epss", "cvss", "hot",
        "dependency", "bundled", "age_days", "kev_age_days", "version_verdict", "criticality", "exposure",
        "kind", "attacked",
    }
)  # fmt: skip
RELEASE_FIELDS = frozenset(
    {"release.type", "release.fixes_open_finding", "eol_days", "criticality", "exposure"}
)


class Rule(Strict):
    when: str
    level: LevelField
    reason: str | None = None
    compiled: Expr | None = Field(default=None, exclude=True, repr=False)


class Modifier(Strict):
    when: str
    cap: LevelField
    reason: str | None = None
    compiled: Expr | None = Field(default=None, exclude=True, repr=False)


class Route(Strict):
    levels: list[LevelField] = Field(min_length=1)
    domain: Literal["security", "release"]
    mode: Literal["instant", "digest"]
    channels: list[str] = Field(min_length=1)
    # release routes only: which releases (ADR-067); empty = every type
    types: list[Literal["major", "minor", "patch", "security", "eol"]] = []

    @model_validator(mode="after")
    def _types_for_releases(self) -> Route:
        if self.types and self.domain != "release":
            raise ValueError("types is for domain: release")
        return self


class QuietHours(Strict):
    from_: HHMM = Field(alias="from")
    to: HHMM
    allow: list[LevelField] = []


class DigestRules(Strict):
    """What the daily digest lists one by one and what it only counts (ADR-031)."""

    # updated old records (not exploited, level not raised) below this level are only counted
    list_updated_from: LevelField = Level.MEDIUM
    # chat channels: CVE links on a folded product line, the rest counted; 0: all. Mail lists all.
    links_per_group: int = Field(default=0, ge=0)
    max_parts: int = Field(default=20, ge=1, le=50)  # messages per digest (Telegram, Discord); email: all


class InstantGrouping(Strict):
    """Several instant findings for one item in one cycle: one message (ADR-033)."""

    min_findings: int = Field(default=4, ge=2)  # this many or more of one item and level are grouped
    max_level: LevelField = Level.HIGH  # above this level (CRITICAL) every finding keeps its own message


class Schedule(Strict):
    timezone: str = "UTC"
    digest: Cron | None = None
    weekly: Cron | None = None
    quiet_hours: QuietHours | None = None

    @field_validator("timezone")
    @classmethod
    def _tz(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError(f"unknown timezone {value!r}") from None
        return value


class Escalation(Strict):
    resend_on_level_increase: bool = True
    resend_on: list[Literal["kev_added", "exploit_published", "epss_cross_threshold"]] = []


class ExploitArchive(Strict):
    """Keep a copy of each posted PoC: a .tar.gz of the exact commit, never extracted (ADR-025)."""

    enabled: bool = False
    dir: str | None = None  # default: <data dir>/poc-archive
    max_mb: int = Field(default=25, gt=0, le=500)  # bigger repositories: link only
    total_gb: float = Field(default=5.0, gt=0)
    keep_days: int = Field(default=90, gt=0)


class ExploitFeed(Strict):
    """The general exploit feed (ADR-025): one post per CVE when its first public PoC appears."""

    channels: list[str] = Field(min_length=1)
    min_cvss: float = Field(default=8.0, ge=0, le=10)
    min_epss: float = Field(default=0.1, ge=0, le=1)
    max_age_days: int = Field(default=365, gt=0)  # older CVEs only if in KEV or in my stack
    exclude_re: Regex | None = r"wordpress (?:plugin|theme)|\bplugin for wordpress\b|\bwp[- ]"
    skip_forks: bool = True
    max_repos: int = Field(default=5, gt=0, le=10)
    max_posts_per_cycle: int = Field(default=10, gt=0)
    silent: bool = True
    # later PoCs for a CVE already posted, as a reply to that post (ADR-065); per CVE and destination,
    # 0 = only the first PoC
    followups: int = Field(default=5, ge=0, le=20)
    archive: ExploitArchive = ExploitArchive()


class FleetRules(Strict):
    """What Waldo does with the Wazuh inventory (ADR-034). Off when absent."""

    channels: list[str] = Field(
        min_length=1
    )  # channel refs, e.g. tg-security:environment, discord-environment
    # instant alert when a CVE on the fleet has one of these signals (once per CVE and signal)
    alert_on: list[Literal["kev", "exploited", "weaponized", "poc", "epss", "attacked"]] = [
        "kev", "exploited", "weaponized", "epss", "attacked",
    ]  # fmt: skip
    min_epss: float = Field(default=0.1, ge=0, le=1)
    show_hosts: bool = True  # host names in messages; false: counts only
    max_hosts: int = Field(default=5, ge=0)
    suggest_min_hosts: int = Field(default=2, ge=1)  # watchlist suggestions: on at least this many hosts


class Reminders(Strict):
    """Overdue patches (ADR-038): past the SLA deadline (rules.sla) or the CISA KEV due date."""

    min_level: LevelField = Level.HIGH  # watchlist findings at or above this level
    snooze: Duration = timedelta(days=7)  # the Snooze button
    mute: Duration = timedelta(days=30)  # the Mute button


class BackupRules(Strict):
    """A compressed copy of the database a day (ADR-041), kept within a budget."""

    enabled: bool = True
    keep_daily: int = Field(default=7, ge=0)
    keep_weekly: int = Field(default=4, ge=0)  # Monday copies
    max_mb: int = Field(default=500, ge=10)  # the whole backups folder
    dir: str | None = None  # default: <data dir>/backups


class StorageRules(Strict):
    """Database housekeeping (ADR-078): how long the audit log is kept. 0 keeps it forever."""

    audit_days: int = Field(default=180, ge=0)


class PowerRules(Strict):
    """A laptop: no cycles, no polling while on battery (ADR-060). Manual commands still run."""

    pause_on_battery: bool = False


class ExposureRules(Strict):
    """Your internet-facing side from Certificate Transparency, DNS and Shodan InternetDB (ADR-044).
    Passive: nothing is scanned."""

    domains: list[str] = Field(min_length=1)
    include: list[Regex] = []  # keep only host names matching one of these
    exclude: list[Regex] = []
    every: Duration = timedelta(hours=24)
    channels: list[str] = []  # alerts: a new open port, a new CVE on your IP


class SbomUrl(Strict):
    """An SBOM published by a server or a CI job (CycloneDX JSON), fetched over HTTPS."""

    name: str = Field(pattern=r"^[A-Za-z0-9._-]+$")
    url: HttpUrl
    token_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]*$")  # Bearer token from .env
    verify_tls: bool = True
    ca_file: str | None = None


class SbomSsh(Strict):
    """An SBOM file that a server writes itself (a syft cron job), read over SSH with your keys:
    ``ssh -o BatchMode=yes <host> cat -- <path>``. Nothing else is run on the server."""

    name: str = Field(pattern=r"^[A-Za-z0-9._-]+$")
    host: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]*$")  # an ~/.ssh/config alias or user@host
    path: str = Field(pattern=r"^/[A-Za-z0-9._/-]+[.]json$")


class SbomRules(Strict):
    """Software bills of materials (ADR-047): CycloneDX JSON from a folder, URLs, or container
    images scanned with syft. Their components are your installed versions; OSV says which of
    them have known vulnerabilities."""

    dir: str | None = None  # default: <config dir>/sbom; every *.json in it
    urls: list[SbomUrl] = []
    ssh: list[SbomSsh] = []
    images: list[str] = []  # scanned with syft when it is installed (registry or local docker)
    every: Duration = timedelta(hours=6)
    max_age: Duration = timedelta(days=14)  # older SBOMs are reported as stale
    osv: bool = True  # ask osv.dev; sends package names and versions, nothing else
    channels: list[str] = []  # instant: a component with a KEV, attacked or exploited vulnerability


class WeeklyReport(Strict):
    """The weekly report on schedule.weekly (ADR-038): the week's findings, what was done, what is
    overdue, source health and watchlist suggestions."""

    channels: list[str] = Field(min_length=1)
    suggestions: bool = True


class PatchTuesday(Strict):
    """One summary of Microsoft's monthly release for your products (ADR-075)."""

    channels: list[str] = Field(min_length=1)
    hour: int = Field(default=9, ge=0, le=23)  # the Wednesday after, in schedule.timezone


class LeaksGitlab(Strict):
    """Your GitLab, scanned with gitleaks over the whole history of every project the token sees."""

    url: HttpUrl
    token_env: str = Field(default="GITLAB_TOKEN", pattern=r"^[A-Z][A-Z0-9_]*$")  # read_api + read_repository
    groups: list[str] = []  # only these groups (with subgroups); empty: every project the token sees
    exclude: list[Regex] = []  # project paths to skip, e.g. '^sandbox/'
    max_repo_mb: int = Field(default=500, ge=1)  # bigger repositories are skipped and named
    budget_minutes: int = Field(default=5, ge=1, le=60)  # per cycle; the rest goes on next time
    every: Duration = timedelta(hours=24)  # a project is scanned again after new activity, at most this often
    verify_tls: bool = True
    ca_file: str | None = None


class LeaksRules(Strict):
    """Leaked secrets and internal names (ADR-053). Results are private: they go only to
    ``channels`` (keep them private: a Discord channel of your own, email), and ``waldo leaks``."""

    keywords: list[str] = Field(min_length=1)  # searched on public GitHub, e.g. your domains
    github: bool = True
    exclude_repos: list[Regex] = []  # owner/repo on GitHub to ignore (your own public code)
    gitlab: LeaksGitlab | None = None
    web: bool = False  # one GET per own host name for /.git/HEAD and /.env (needs exposure:)
    every: Duration = timedelta(hours=6)
    channels: list[str] = []  # empty: only the terminal


class DashboardRules(Strict):
    """One HTML page for management (ADR-048): overdue, weekly trends, top fleet risks, exposure,
    SBOMs, end of life. Written to the data folder once a day and after the weekly report."""

    enabled: bool = True
    path: str | None = None  # default: <data dir>/dashboard.html
    every: Duration = timedelta(hours=24)
    weeks: int = Field(default=12, ge=4, le=52)  # how many weeks the trend charts show
    show_hosts: bool = True  # host names in the tables; false: counts only
    # the page as a file with the weekly report (Telegram / Discord); empty: written only. It names
    # hosts and vulnerabilities: send it only where the readers may see that.
    channels: list[str] = []


class RulesFile(Strict):
    thresholds: dict[str, float] = {}
    security: list[Rule] = Field(min_length=1)
    modifiers: list[Modifier] = []
    release: list[Rule] = []
    sla: dict[str, Duration] = {}
    routes: list[Route] = Field(min_length=1)
    schedule: Schedule = Schedule()
    escalation: Escalation = Escalation()
    digest: DigestRules = DigestRules()
    grouping: InstantGrouping = InstantGrouping()
    fleet: FleetRules | None = None  # Wazuh inventory; off when absent
    reminders: Reminders = Reminders()
    backup: BackupRules = BackupRules()
    storage: StorageRules = StorageRules()
    power: PowerRules = PowerRules()
    exposure: ExposureRules | None = None  # off when absent
    weekly_report: WeeklyReport | None = None  # off when absent
    patch_tuesday: PatchTuesday | None = None  # off when absent
    sbom: SbomRules | None = None  # off when absent
    dashboard: DashboardRules = DashboardRules()
    # private destinations for facts about your own environment (ADR-055): your versions and hosts,
    # end of life, exposure. Empty: one audience, everything goes everywhere.
    environment_channels: list[str] = []
    leaks: LeaksRules | None = None  # off when absent
    exploits: ExploitFeed | None = None  # the general exploit feed; off when absent

    @field_validator("sla")
    @classmethod
    def _sla_levels(cls, value: dict[str, timedelta]) -> dict[str, timedelta]:
        for key in value:
            _level(key)
        return value

    def compile_all(self) -> list[tuple[tuple[str | int, ...], str]]:
        """Compile every ``when`` once. Returns (path, error) pairs; empty means all valid.

        Unknown names are errors here, not runtime surprises.
        """
        threshold_names = frozenset(self.thresholds)
        groups: list[tuple[str, list[Any], frozenset[str]]] = [
            ("security", self.security, SECURITY_FIELDS | threshold_names),
            ("modifiers", self.modifiers, SECURITY_FIELDS | threshold_names),
            ("release", self.release, RELEASE_FIELDS | threshold_names),
        ]
        errors: list[tuple[tuple[str | int, ...], str]] = []
        for group, rules, allowed in groups:
            for idx, rule in enumerate(rules):
                try:
                    compiled = compile_expr(rule.when, allowed)
                except ExprError as exc:
                    errors.append(((group, idx, "when"), str(exc)))
                    continue
                object.__setattr__(rule, "compiled", compiled)
        return errors
