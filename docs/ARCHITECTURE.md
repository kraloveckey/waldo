# Waldo – architecture

Document version: 0.3 (2026-12-17). Status: in use; decisions since are in `docs/DECISIONS.md`.

## 0. Principles

Not broken without an entry in `docs/DECISIONS.md`.

1. **Deterministic.** "Does this concern us" and the risk level are decided by rules and data only.
   An LLM (if ever added) may only write summary text – never filter, score or produce links.
2. **Explicit control.** All configuration is YAML in git, validated by a schema (`waldo config validate`).
   No hidden defaults; every rule is visible in a file.
3. **Silence is a feature.** One threat = one message. Re-notify only on escalation
   (added to KEV, public exploit appeared, EPSS jumped). Everything else goes to the digest.
4. **Every message answers three questions:** what happened, why it concerns us, what to do –
   plus a direct link to the primary source (never a landing page).
5. **Many sources, one record.** Ingest from several overlapping sources for reliability,
   correlate by identifier (CVE / GHSA / vendor ID), never send duplicates.
6. **Feed content is untrusted input.** Per-channel escaping, no @mentions, defusedxml, size limits.
   PoC links are shown as links only, labelled unverified – Waldo never clones or runs them.
7. **Observable.** Health of every source is visible; heartbeat to Uptime Kuma; dry-run and mock modes.
8. **Portable.** Same code runs on a Linux server (Docker or systemd) and on a MacBook (Docker or
   native with launchd). No OS-specific paths in code.
9. **Modular.** Source, matcher, enricher, channel – plugins with one interface each.

## 1. Context and system boundary

```mermaid
flowchart LR
  subgraph Internet["Public sources"]
    CVE[cvelistV5 / NVD API / OSV / GHSA]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    VEND[Vendors: MSRC, Fortinet, Atlassian, GitLab, Ubuntu USN, Debian, Red Hat CSAF...]
    CERT[CERT-UA, CISA advisories]
    INTEL[Exploit intel: PoC-in-GitHub, Exploit-DB, Metasploit, Nuclei, CIRCL sightings]
    NEWS[News and research blogs]
    REL[GitHub Releases, Docker Hub, endoflife.date, vendor pages]
  end

  subgraph Waldo
    C[Collectors] --> N[Normalizer] --> X[Correlator] --> E[Enrichers] --> M[Matcher] --> S[Scorer] --> R[Router] --> D[Delivery outbox]
    DB[(SQLite)]
  end

  CFG[(config/*.yaml in git)] --> Waldo
  Internet --> C
  D --> TG[Telegram group, topics]
  D --> DC[Discord server: #cve, #releases]
  D --> EM[Email]
  D --> OT[Google Chat / Slack / Teams / webhook]
  Waldo -. heartbeat .-> UK[Uptime Kuma push]
```

Waldo is **outbound only**: it listens on nothing until phase 5 (optional bot commands).

## 2. Runtime targets

Same codebase, three ways to run:

| Target | How | Data / config paths |
|---|---|---|
| Linux server, container | `docker compose up -d` | volumes `./data:/data`, `./config:/config:ro` |
| Linux server, native | `uv tool install waldo` + systemd service or timers | `/etc/waldo/`, `/var/lib/waldo/` |
| MacBook | Docker Desktop / OrbStack, **or** native + launchd agent | `~/Library/Application Support/waldo/` (via `platformdirs`) |

Rules that keep it portable: paths come from `platformdirs` or `--config-dir/--data-dir`; no
`fcntl`-only locking (use a DB lock row + `filelock`); scheduler is internal (`waldo run`), so cron/launchd
are optional; a laptop that slept catches up on wake because collectors work from cursors, not
from wall-clock windows.

## 3. Data flow (pipeline)

Each run is one pass. Every stage is idempotent: re-running never creates duplicates.

| Stage | Responsibility | In → Out |
|---|---|---|
| **Collect** | fetch a source honouring ETag/Last-Modified, cursor (`since`), rate limits | URL → `raw_items` |
| **Normalize** | map to the common `Event` model; extract CVE/GHSA/vendor IDs, CPEs, purls, versions, reference URLs and tags | raw → `Event` |
| **Correlate** | merge events about one threat into a `Threat` (§4.3) | `Event` → `Threat` |
| **Enrich** | KEV, EPSS, CVSS selection, SSVC, exploit intel (PoC / exploit / scanner template / research links) | `Threat` + metadata |
| **Match** | compare with the watchlist (§5): CPE → purl → aliases → version | `Threat` → `Match[]` |
| **Score** | deterministic rules from `config/rules.yaml` → level + reasons | `Match` → `Finding` |
| **Route** | channels and mode: instant / digest / silent; quiet hours; escalation | `Finding` → `Notification` |
| **Render** | per-channel templates (Telegram HTML, Discord embed, Email HTML + text) | `Notification` → payload |
| **Deliver** | outbox with retries, backoff, idempotency key, channel rate limits | payload → sent |
| **Audit** | what we saw, why we decided, whom we told | everything → `audit_log` |

Release watch uses the same pipeline with `Event.kind = release` and its own scoring rules (§6).

## 4. Data model

### 4.1 Entities

```mermaid
erDiagram
  SOURCE ||--o{ EVENT : produces
  EVENT }o--|| THREAT : "correlated into"
  THREAT ||--o{ REFERENCE : "has"
  THREAT ||--o{ MATCH : "matched to"
  WATCH_ITEM ||--o{ MATCH : ""
  MATCH ||--|| FINDING : "scored as"
  FINDING ||--o{ NOTIFICATION : "routed as"
  NOTIFICATION ||--o{ DELIVERY : "attempts"
```

| Table | Key fields |
|---|---|
| `sources_state` | source_id, cursor, etag, last_modified, last_ok_at, last_error, items_last_run |
| `events` | id = sha256(source + guid), source_id, kind (`vuln`/`advisory`/`news`/`release`), title, url, published_at, ids[], cpes[], purls[], versions, raw_ref |
| `threats` | key, aliases[] (all known IDs), title, cvss, cvss_source, epss, kev, kev_added_at, ransomware, exploit_maturity, first_seen, last_changed, fingerprint |
| `references` | threat_key, url (normalized), type (`advisory`/`patch`/`poc`/`exploit`/`scanner`/`writeup`/`news`/`mitigation`), source_id, title, first_seen, stars (GitHub PoC), verified (bool) |
| `matches` | threat_key, watch_id, how (`cpe`/`purl`/`alias`), version_verdict (`affected`/`not_affected`/`unknown`), evidence |
| `findings` | threat_key, watch_id, level, reasons[], state (`new`/`notified`/`updated`/`acked`/`muted`), notified_level |
| `notifications` | finding_id, channel_id, mode, idempotency_key, status, attempts, sent_at, external_id (message id for replies/threads) |
| `audit_log` | ts, actor, action, object, details JSON |

### 4.2 Finding lifecycle (anti-spam)

```mermaid
stateDiagram-v2
  [*] --> new
  new --> notified: sent (instant or digest)
  notified --> updated: level increased (KEV, public exploit, EPSS)
  updated --> notified: escalation sent as reply / thread
  notified --> acked: human acknowledged (phase 5)
  notified --> muted: product or threat muted
  acked --> updated: level rose to CRITICAL
```

`fingerprint` = hash of decision-relevant fields (kev, epss bucket, cvss, exploit_maturity, fixed versions).
Fingerprint change → re-score → escalation message only if the level went up; otherwise silent update
(new references are added to the record and appear in the next digest).

### 4.3 Multi-source correlation without duplicates

Many overlapping sources make Waldo reliable; correlation keeps it quiet.

1. **Identifier graph.** Every event contributes all IDs it mentions (CVE, GHSA, vendor IDs like
   `FG-IR-26-123`, `USN-7000-1`, `MSRC CVE-...`, `RHSA-...`, `DSA-...`). OSV/GHSA `aliases` and
   cvelistV5 references link them. IDs that share an edge belong to one `Threat` (union-find).
2. **Canonical key.** CVE if any; else GHSA; else vendor advisory ID; else normalized URL hash.
   When a CVE appears later for a vendor-only threat, the threat is re-keyed and its history kept.
3. **Field precedence** (configurable): CVSS from CNA → CISA ADP (Vulnrichment) → NVD → vendor text;
   affected versions from CNA / OSV → vendor advisory → NVD CPE ranges; "exploited" from KEV →
   vendor statement → CERT → news.
4. **Reference dedup.** URLs are normalized (scheme, host case, trailing slash, tracking params)
   and stored once per threat with their type.
5. **Batching.** Not-exploited multi-CVE releases of one product (e.g. Chrome) become one finding
   per digest – an idea taken from SecPulse.

## 5. Watchlist and matching

The watchlist (`config/watchlist.yaml`) lists **what we run**. One entry per product:

```yaml
- id: keycloak
  name: Keycloak
  category: identity              # service | os | network | tool | library | saas | desktop
  criticality: crown_jewel        # crown_jewel | high | normal | low
  exposure: internet              # internet | internal | desktop
  match:
    cpe: ["keycloak:keycloak", "redhat:keycloak", "redhat:build_of_keycloak"]   # vendor:product
    purl: ["pkg:maven/org.keycloak/keycloak-services"]
    aliases: ['\bkeycloak\b']
    exclude: ['keycloak-js adapter']
  deployed: { version: "26.4.2" } # optional, enables version-aware matching
  releases: { github: keycloak/keycloak, notify: [major, minor, patch, security] }
```

Matching order, most reliable first:

1. **CPE / CNA affected** – from CVE JSON 5 (`containers.cna.affected[]`, CISA ADP CPEs) and NVD.
2. **purl / ecosystem** – OSV and GHSA for libraries and distro packages.
3. **product text** – the advisory's own `affected` vendor/product (and KEV vendorProject/product) matched
   by aliases; gated per entry by `match.vendors` (ADR-021).
4. **aliases (regex)** – title and summary. For structured records only when the record's vendor is in
   `match.vendors`; for unstructured sources (vendor RSS, CERTs, news) always.
   Word boundaries mandatory, `exclude` for false positives, strict patterns for generic words (php, node, java).
5. **Version** – with `deployed.version` and version ranges available → `affected` / `not_affected` / `unknown`.
   `not_affected` caps the level at INFO (still audited).

Every match stores its **evidence** (which pattern or CPE matched), shown in the message.

**Source of truth for versions:** manual YAML (`deployed.version`). Later, optional importers
can write the same field: `waldo watch set-version keycloak 26.4.3`, a CycloneDX SBOM, or a Wazuh
inventory export. Importers never override a manually pinned value without `--force`.

## 6. Scoring

Rules live in `config/rules.yaml`; first matching rule sets the level, every matching rule adds a reason.

Security baseline:

| Condition | Level |
|---|---|
| match + KEV | **CRITICAL** |
| match + source reports active exploitation / 0-day | **CRITICAL** |
| match + weaponized exploit (Metasploit module, Exploit-DB entry, Nuclei template) | **HIGH** |
| match + EPSS ≥ 0.10, or CVSS ≥ 9.0 on an internet-facing product | **HIGH** |
| match + crown jewel + CVSS ≥ 7.0 | **HIGH** |
| match + RCE / auth bypass class in a self-hosted product | **HIGH** |
| match + public PoC (GitHub) and CVSS ≥ 7.0 | **HIGH** |
| match + advisory / CVE with CVSS ≥ 7.0 | **MEDIUM** |
| match, anything else | **LOW** |
| no match but KEV / mass exploitation | **INFO** (digest context only) |
| version_verdict = not_affected | cap at **INFO** |
| third-party dependency inside a product, not exploited | cap at **LOW** |

Modifiers (ADR-022) cap non-exploited threats at LOW: components bundled in a product (`bundled`), CVEs
published more than 30 days ago (`age_days`), and low-criticality items (the Linux kernel).

`exploit_maturity` is derived from references: `none` → `poc` (unverified GitHub PoC) → `weaponized`
(Metasploit / Exploit-DB / Nuclei) → `exploited` (KEV or vendor/CERT statement).

Release watch:

| Condition | Level |
|---|---|
| release fixes a CVE that is an open Finding | **HIGH** (linked to the finding) |
| release marked as security (CVE or "security" in notes) | **MEDIUM** |
| major release | **MEDIUM** |
| minor / patch | **LOW** |
| our branch EOL ≤ 90 days / ≤ 0 days | **MEDIUM** / **HIGH** |
| prerelease / rc | ignored by default |

Remediation SLA hints are configured in `rules.yaml`, not hard-coded.

## 7. Routing and delivery modes

- **instant** – CRITICAL/HIGH security → Telegram topic "Critical" + Discord `#cve` (+ email for CRITICAL).
- **digest** – MEDIUM/LOW/INFO → daily digest (09:00 weekdays) to email + Telegram topic "Digest".
- **releases** – Discord `#releases` + Telegram topic "Releases", silent (`disable_notification`).
- **weekly** – summary: findings, decisions, source health.
- **quiet hours** – 21:00–08:00 only CRITICAL goes out; the rest waits for the morning.
- **escalation** – level went up → new message marked "Escalation: HIGH → CRITICAL", sent as a reply
  to the first Telegram message (stored `external_id`); on Discord a new embed with the same header
  (webhooks in a normal text channel cannot reply).
- **outbox** – delivery rules, retries and limits: ADR-024.

## 8. Message format

Same structure on every channel, channel-specific rendering:

```
🔴 CRITICAL · Fortinet FortiOS – SSL-VPN heap overflow (CVE-2026-XXXXX)
What:      Pre-auth RCE in SSL-VPN, exploited in the wild (CISA KEV, 2026-11-19)
Why us:    FortiGate (watchlist: fortinet, internet-facing, crown jewel); CPE fortinet:fortios
Risk:      CVSS 9.8 (CNA) · EPSS 62% · KEV ✔ · Ransomware: known · Exploit: weaponized
Action:    Upgrade to 7.4.8 / 7.6.3 or disable SSL-VPN; SLA 72h
Advisory:  FG-IR-26-xxx · NVD · CISA KEV · EPSS
Research:  watchTowr write-up · Rapid7 analysis
Exploits:  Metasploit module · Nuclei template · 3 GitHub PoCs (unverified, may be malicious)
Sources:   Fortinet PSIRT, CISA KEV, cvelistV5 · Waldo #f3a91c
```

- **Telegram** – `parse_mode=HTML`, `<b>`, `<a href>`, `<code>`, `<blockquote expandable>` for long text;
  inline URL buttons (Advisory / NVD / KEV); `message_thread_id` per topic; `disable_notification`
  for LOW and releases; 4096-character limit, truncate description first.
- **Discord** – webhook `embeds`: colour by level, title linked to the advisory, inline fields
  (CVSS / EPSS / KEV / Exploit), footer with sources, timestamp; **always** `allowed_mentions: {"parse": []}`.
  Limits: 10 embeds per message, 6000 characters total, description 4096, 25 fields.
- **Email** – table layout with inline CSS, text/plain alternative, `List-Id`, `Message-ID`/`In-Reply-To`
  for per-day digest threads, "Sources used" table.
- **Google Chat / Slack / Teams** – cardsV2 / Block Kit / Adaptive Cards (phase 3+).
- **Apprise** – fallback for everything else; plain title/body only.

Why not only Apprise: it flattens messages to title/body and loses embeds, buttons, topics and threads.

## 9. Scheduling

- `waldo run` – long-running process with an internal scheduler (works the same on Linux and macOS).
- Or one-shot commands from cron / systemd timers / launchd (`waldo collect --tier A`, `waldo digest`).
- Suggested intervals: KEV, cvelistV5 delta, tier A vendors – 30–60 min; tier B, CERTs – 2–4 h;
  exploit intel – 2 h; releases – 6 h; EOL and EPSS – daily.
- Single-run lock (DB lock row + `filelock`).
- `--dry-run` renders to files, `--mock` uses offline fixtures, `waldo seed` marks existing items as
  seen on first start so channels are not flooded with history.

## 10. Security of Waldo itself

| Risk | Control |
|---|---|
| XXE / billion laughs in feeds | `defusedxml`, response size cap (8 MB), timeouts |
| Injection into messages (Telegram HTML, Discord markdown/mentions) | per-channel escaping, `allowed_mentions: []`, tag whitelist, length caps |
| Malicious PoC repositories | links only, labelled "unverified, may be malicious"; never clone, download or execute; show stars/age |
| Phishing via feed links | display link host; links only from source fields; `rel=noopener` in email |
| Secret leakage (bot tokens, SMTP, GitHub, NVD) | env / docker secrets / macOS Keychain / 0600 files; masked in logs |
| Supply chain | pinned, hashed dependencies (`uv.lock`), Renovate; Waldo watches its own dependencies |
| Container compromise | non-root, read-only rootfs, egress 443 only, no docker.sock |
| Waldo silently dead | Uptime Kuma push heartbeat after every successful cycle; alert when a source fails > N hours |
| LLM (optional) | public feed text only, prompt-injection guard, never generates IDs, versions or links |

## 11. Observability

- structlog JSON to stdout (docker logs / journald / macOS unified log).
- `waldo check-sources` – status, items, newest item, last error per source.
- Source health stored in the DB and summarised in the digest.
- Optional `/metrics` (Prometheus): items_collected, findings_by_level, delivery_failures, source_lag_seconds.

## 12. Module layout

```
src/waldo/
  cli.py                 typer: run, collect, digest, check-sources, config validate, test-notify, seed, watch
  config/                pydantic schemas, YAML loading, ${VAR} substitution, platformdirs
  core/models.py         Event, Threat, Reference, WatchItem, Match, Finding, Notification
  core/pipeline.py       stage orchestration, transactions
  core/correlate.py      identifier graph, canonical keys, field precedence
  store/                 SQLite, migrations, repositories
  sources/
    base.py              Source interface: fetch(cursor) -> list[RawItem]; health()
    rss.py, html.py      generic RSS/Atom; listing pages without RSS (link_re + date_re)
    cvelist.py           cvelistV5: streamed newest-first deltaLog.json + per-record fetch (ADR-019)
    nvd.py               NVD API 2.0 with API key (lastModStartDate)
    osv.py, ghsa.py      OSV.dev, GitHub Advisory Database
    kev.py, epss.py      CISA KEV, FIRST EPSS
    csaf.py              CSAF 2.0 providers (phase 4)
    intel/               poc_github.py, poc_search.py, weaponized.py (Exploit-DB, Metasploit, Nuclei)
    releases/            github.py, dockerhub.py, eol.py, web.py
  enrich/                kev, epss, cvss_select, exploit_maturity, reference_classifier
  match/                 cpe.py, purl.py, alias.py, version.py
  score/                 rules engine (YAML → predicates), explain()
  route/                 routes, quiet hours, escalation, digest batching
  notify/
    base.py              Channel interface: render(notification) -> payload; send(payload)
    telegram.py, discord.py, email.py, gchat.py, slack.py, webhook.py, apprise.py
    templates/           jinja2 per channel
  report/                daily digest, weekly report, CSV export
  observability/         logging, heartbeat, metrics
```

Dependency rule: `core` depends on nothing; `sources`, `enrich`, `notify` depend only on `core`.
