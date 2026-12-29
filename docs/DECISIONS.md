# Waldo – decision log (ADR-lite)

Format: number · date · status (proposed / accepted / superseded) · decision · why · alternatives.
New decisions are appended; old ones are never edited, only marked superseded.

### ADR-001 · 2026-11-19 · accepted – Deterministic pipeline, LLM optional and text-only
**Why:** reproducible decisions, no invented CVEs or links, predictable cost.
**Alternative:** an LLM agent that browses sources itself – flexible, but non-deterministic and with no completeness guarantee.

### ADR-002 · 2026-11-19 · accepted – Python 3.12 + async httpx + pydantic v2
**Why:** rich ecosystem for feeds, CSAF, OSV; pydantic gives config validation; runs on Linux and macOS.
**Alternative:** Go (single binary) – faster, but slower development and fewer ready-made parsers.

### ADR-003 · 2026-11-19 · accepted – Configuration as YAML in git
**Why:** explicit control, reviewable changes, schema validation, no dependency on Google APIs.
**Alternative:** spreadsheet-based watchlist – friendly for non-technical users; an importer can be added later.

### ADR-004 · 2026-11-19 · accepted – SQLite (WAL) as the single source of truth
**Why:** single node, small volumes, zero administration, trivial backup, works the same on a laptop.
**Revisit when:** multi-user web UI or several instances → PostgreSQL (SQLAlchemy keeps the schema portable).

### ADR-005 · 2026-11-19 · accepted – Native Telegram / Discord / Email adapters, Apprise as fallback
**Why:** embeds, buttons, topics and threads are what makes messages enterprise-grade; Apprise flattens them.

### ADR-006 · 2026-11-19 · accepted – Layered matching: CPE → purl → aliases → version
**Why:** text-only regex gives false positives and misses; structured identifiers are more precise.

### ADR-007 · 2026-11-19 · superseded by ADR-010 – cvelistV5 as the primary CVE source

### ADR-008 · 2026-11-19 · accepted – One threat = one message; re-notify only on escalation
**Why:** alert fatigue is the main reason such systems stop being read.

### ADR-009 · 2026-11-20 · accepted – Portable runtime: Linux server and macOS (Q1)
**Decision:** one codebase; run as Docker container, native systemd service, or native on macOS with launchd.
Internal scheduler (`waldo run`), `platformdirs` paths, cursor-based collectors so a laptop that slept catches up.
**Consequence:** CI runs tests on Linux and macOS; no `fcntl`-only code.

### ADR-010 · 2026-11-20 · accepted – Multiple overlapping CVE sources, correlated into one record (Q2)
**Decision:** cvelistV5 (official list, hourly deltas, CISA ADP), NVD API with key (CPE, CVSS),
GHSA/OSV (packages, aliases) and vendor advisories are all ingested. A correlator merges them by an
identifier graph (CVE / GHSA / vendor IDs) with field precedence; one threat = one record = one message.
**Why:** no single source is complete or fast enough; overlap gives reliability, correlation removes duplicates.

### ADR-011 · 2026-11-20 · accepted – Exploit and research intelligence as references
**Decision:** each threat carries typed references: advisory, patch, poc, exploit, scanner, writeup, mitigation.
Sources: CVE reference tags, PoC-in-GitHub index, Exploit-DB, Metasploit module metadata, Nuclei templates,
CIRCL sightings, research blogs. `exploit_maturity` (none / poc / weaponized / exploited) feeds scoring.
**Safety:** PoC links are shown only as links, labelled unverified and possibly malicious; Waldo never clones,
downloads or runs them.

### ADR-012 · 2026-11-20 · accepted – Delivery targets (Q3)
**Decision:** Telegram forum group with topics (Critical, Digest, Releases); own Discord server with
`#cve` and `#releases` channels; email for CRITICAL and digests.

### ADR-013 · 2026-11-20 · accepted – Versions maintained manually in YAML (Q5)
**Decision:** `deployed.version` in `watchlist.yaml` is the source of truth. Convenience: `waldo watch set-version`.
Optional importers (SBOM, Wazuh export) later; they never override a pinned value without `--force`.

### ADR-014 · 2026-11-20 · accepted – Reference projects are external (Q4)
**Decision:** SecPulse and an LLM-based digest we looked at belong to other people and live independently.
Waldo borrows ideas and source URLs only; no integration, migration or parity targets.

### ADR-015 · 2026-11-20 · accepted – Language and typography
**Decision:** code, comments, docs and commits in English. Never use the em dash; use the en dash "–".

### ADR-016 · 2026-11-20 · accepted – uv for environments, locking and installation
**Decision:** `uv` manages the Python version, virtualenv, dependency lock (`uv.lock`, cross-platform, hashed)
and native installation (`uv tool install`). The uv version is pinned in CI and the Dockerfile.
**Why:** one tool on Linux and macOS instead of pip + pip-tools + virtualenv + pyenv + pipx; a single
lock file valid for every platform; hashed lock entries reduce supply-chain risk; fast CI and image builds.
**Escape hatch:** metadata stays in standard `pyproject.toml` (PEP 621) with the `hatchling` build backend,
so pip / Poetry / Hatch can take over without code changes.
**Risks:** young, fast-moving tool backed by one company – mitigated by pinning and standard metadata.

### ADR-017 · 2026-11-20 · accepted – Synchronous httpx with a small thread pool (refines ADR-002)
**Decision:** sources use a synchronous `httpx.Client`; the collector fetches due sources in a
`ThreadPoolExecutor` (4 workers) and writes to SQLite afterwards in one thread, one transaction per source.
**Why:** a few dozen feeds per cycle do not need asyncio; sync code is simpler to write, test and debug,
and SQLite writes stay single-threaded. Switch to async only if the source count or latency demands it.

### ADR-018 · 2026-11-20 · accepted – Phase 0 closed with Docker verification deferred
**Decision:** phase 0 DoD is met on Linux (sandbox) and macOS (owner's MacBook, 2026-11-20). The owner has no
Docker locally, so the image build is verified by the CI `docker` job or the first server deployment.
A real Uptime Kuma heartbeat is verified during phase 1 live operation.

### ADR-019 · 2026-11-20 · accepted – cvelistV5 via streamed `deltaLog.json`, not release zips
**Decision:** the `cvelist` source streams `cves/deltaLog.json` from raw.githubusercontent.com, stops at
the first entry not newer than its cursor, then fetches each changed record individually. Record URLs are
built from the CVE ID; URLs inside the feed are never followed. First run reads only `backfill` (2h).
Failed records are retried on the next runs (3 attempts), `max_records` caps one run.
**Why:** the delta log is ~30 MB and changes every ~7 minutes, but is newest-first, so a run reads
~100 KB. Hourly release zips are cumulative since midnight (more data, a midnight gap to handle) and need
github.com / the API; raw.githubusercontent.com alone is enough here. Live test: 137 records in 2.7 s.
**Gap handling:** if the log no longer reaches back to the cursor (Waldo off > 30 days) the run says so.

### ADR-020 · 2026-11-20 · accepted – Matching cannot rely on CPE
**Finding:** in a live sample only 6 of 137 new CVE records carried CPEs (CNAs rarely fill them);
47 had a purl, almost all had vendor/product text. CISA ADP adds CPEs later for some records.
**Decision:** the matcher treats CNA `affected.vendor/product` and purls as first-class inputs next to CPE,
and aliases as the fallback for unstructured sources. CPE-only matching would miss most new CVEs.

### ADR-021 · 2026-11-23 · accepted – Vendor gate for text-based matching
**Decision:** watch items list `match.vendors` (as advisories spell them). For records that name a
vendor/product, the product-text layer applies per affected entry only when that entry's vendor matches
(prefix match on normalized names: "Oracle Corporation" is "Oracle"), and the title/summary layer only when
the record's vendor matches. Entries without a vendor, and unstructured events (RSS, news), are not gated.
**Why:** live data on 2026-11-20/23 produced false positives from generic words in other vendors' records:
Ettercap "NTLM" and kerberos.io "Kerberos Agent" → Windows, Traefik "Ingress NGINX" → nginx, Citrix/VMware/
Sophos KEV entries → Windows. With the gate all of them disappear and no true KEV match was lost.

### ADR-022 · 2026-11-23 · accepted – Noise caps in rules.yaml, tuned on a 24h live sample
**Decision:** new rule fields `bundled` (matched only via the product list, the product not named in the
text) and `age_days`; modifiers cap at LOW unless exploited: bundled components, CVEs published > 30 days
ago, items with `criticality: low`. The Linux kernel is a separate low-criticality, batched item.
**Why:** 24h of real cvelistV5 data (1396 records) with the draft watchlist gave 9 HIGH / 156 MEDIUM / 339 LOW:
hundreds of kernel CVEs, netty/resteasy CVEs filed against "Red Hat build of Keycloak", old records being
updated. After the change: 1 HIGH (a real Keycloak flaw), 2 MEDIUM (Oracle Java SE, Synology DSM), the rest
LOW for the digest. Exploited (KEV / SSVC active) threats are never capped.

### ADR-023 · 2026-11-23 · accepted – Finding origin: seed, rematch, live
**Decision:** every finding records where it came from. The first processing of a database (or `waldo seed`)
creates `seed` findings, a watchlist change re-matches all threats and creates `rematch` findings, everything
else is `live`. Only `live` findings are candidates for instant notification; seed and rematch are history
or a one-off summary.
**Why:** adding Fortinet to the watchlist must not fire 32 historical KEV alerts, and the first start must
not flood the channels.

### ADR-024 · 2026-11-24 · accepted – Outbox semantics
**Decision:** each cycle routes `live` findings in state new/updated by `rules.yaml` routes into a
`notifications` table, one row per (finding, channel, mode, level) – that key is unique, so retries and
repeated cycles never duplicate a message, and a level increase is a new row. Instant rows are delivered
highest level first, at most 20 per cycle, with a short gap between API calls. Errors: 429 waits the
API's `retry_after` without spending an attempt; 400/401/403/404 fail at once; others retry after
1 m, 5 m, 30 m, 2 h, then fail. An escalation replies to the earlier Telegram message. Quiet hours set
`next_attempt_at` to the end of the window (levels in `allow` go out at once). Watch items with `batch`
go to the digest unless exploited. A channel without secrets is skipped with a warning; rows already
queued for it stay pending until it is configured. Digest rows are recorded now, sent in phase 3.
Error texts never contain tokens or webhook URLs.
**Why:** a reference digest re-sent the same item repeatedly (RESEARCH §5); a database key, not memory of
"what was sent", is what makes "exactly one message per threat and level" hold across restarts.

### ADR-025 · 2026-11-26 · accepted – Exploit feed
**Decision:** PoC-in-GitHub's README (one ~8 MB index, ETag) is a source (`type: poc_github`): one event
per CVE with its repositories as `poc` references. That alone gives part (a): a PoC for a CVE in my stack
raises `exploit_maturity` and the existing rule "PoC + CVSS ≥ 7 → HIGH" escalates the finding. Part (b),
the general feed, is a separate stage after processing (`waldo/exploits.py`, `rules.yaml → exploits`):
new PoC references since a cursor (the first run only sets the cursor), cvelist record fetched on demand
for CVEs Waldo never saw, repository metadata from `<year>/<CVE>.json`, then a filter: in my stack, or
in KEV, or CVSS ≥ 8 / EPSS ≥ 0.1, published within a year, not a WordPress plugin, not a fork, and the
first PoC for that CVE. One post per CVE and channel (`exploit_posts`, unique), silent by default.
Optional archive: `.tar.gz` of the head commit from codeload.github.com, ≤ 25 MB each, ≤ 5 GB total,
90 days, mode 0400, never extracted; links are pinned to that commit (`/tree/<sha>`).
**Why:** fake PoCs with backdoors are common, and a repository can be swapped after it was posted; a
commit link and a frozen copy keep what was seen. Endpoint protection flags such archives, so they are
off by default and meant for the Linux server.

### ADR-026 · 2026-11-26 · accepted – A source added later is seeded on its own
**Decision:** the first successful run of each source is recorded (`meta.seed_sources`); threats that
only events from such runs changed are scored with origin `seed`, even when the database itself was
seeded long ago.
**Why:** the PoC index brought 6,800 CVEs at once; with database-level seeding only, 1,018 of them became
`live` findings and 10 of those HIGH or CRITICAL – old news sent as alerts.

### ADR-027 · 2026-11-26 · accepted – Message layout
**Decision:** one layout for every channel, decision first: level · product → title → `CVE` · CVSS ·
EPSS · KEV → one "why now" signal (exploited / public PoC / likely exploited) → affected products with
version ranges, fixed versions, "Patch by <date>" (first seen + SLA, or the KEV due date if earlier),
CISA action only when it is not the generic one → description collapsed (Telegram expandable quote,
Discord trimmed) → exploit links labelled untrusted → small print (why it matched, level reasons,
sources, id). Links are buttons in Telegram (primary source full width, then up to three) and a links
field in Discord. Repeated product prefixes in titles are removed.
**Why:** the first version read as a field dump: equal weight for everything, the date to act on had
to be computed by the reader, and the description pushed the important lines below the fold.

### ADR-027a · 2026-11-27 · accepted – Message layout v3 (supersedes the v2 layout in ADR-027)
**Decision:** the owner found v2 tiring to read: bold on every line, a field grid in Discord, the whole
product family in "Affected" (20 VMware products), rule expressions in the small print. v3: bold only for
"LEVEL · product" and the deadline date; one fact line (CVE · CVSS · EPSS · exploited / public PoC);
"Patch by <date>" or "Overdue since <date>"; "Affected" only for entries that match the item's aliases
(two at most) with "→ fixed in"; "Why me" from the item's criticality and exposure (crown jewel,
internet-facing); the description collapsed; links and the first PoC as buttons in Telegram and one link
line in Discord; no debug small print (`waldo explain` has it). Items that group products show the
product that matched ("Sudo", "VMware vCenter Server") in the headline. Discord: one embed, no fields,
author line = headline, title = advisory title linked to the primary source, description = facts,
quoted summary, links.

## ADR-027b – Message layout v4: chunked groups, anchors and a Discord field grid

**Date:** 2026-11-27 · **Status:** accepted · supersedes the layout part of ADR-027a

**Context.** v3 cut the noise but read as one block: one bold word, no labels, no space between
groups, an emoji only on the PoC button. The owner found it hard on the eyes. Common alerting
practice says the opposite of v3: Slack's message design guide breaks long updates into chunks with
emoji and bold titles; Grafana's alert template guide asks for clear headings and structure; Discord
alert bots (update-watcher, Wazuh integrations, uptime monitors) put the compared numbers into
inline fields.

**Decision.**
- Telegram: groups separated by a blank line – headline and title / risk (ID, scores, exploit
  signal, deadline with time left) / affected as a bullet list with "Fixed in" / why me /
  collapsed description. Every fact line starts with an emoji anchor and a bold label; values are
  plain. The CVE id is `code` (tap to copy).
- Buttons: every button has the same icon as its kind of link (📄 advisory, 🩹 patch, 🆔 CVE,
  🗂 NVD, 🚨 KEV); the PoC gets its own row and names the repository ("⚠️ PoC · owner/repo").
- Discord: headline as author, linked title, short description, then a 3 by 2 grid of inline
  fields (ID, CVSS, EPSS / Exploit, Patch by, Why me; missing values show "–" so the grid never
  shifts) and full-width fields for Affected, PoC and Links.
- Exploit posts follow the same structure.
- Terminal logo: braille 24 by 10 (was 38 by 16), inline image 10 columns.

**Consequences.** Messages are taller but scannable; the layout lives only in `notify/render.py`.

**Revision 2026-11-27 (owner review of v4).**
- Inline separator is " | ": the middle dot was too small to read as a separator.
- Label and value lines use a colon ("Patch by: …", "Why me: …", "Fixed in: …").
- Telegram buttons in two rows: the primary source and the PoC side by side, then the other links.
  The PoC button names the repository once ("⚠️ PoC: owner/repo").
- Discord PoC field is two lines like every other field: the warning is in the field name.
- Version ranges use the GitHub advisory notation (">= 2.0, < 2.4.1") instead of "2.0 – <2.4.1".
- Discord escapes ">" only at the start of a line, where it would open a quote.

**Revision 2026-11-27 (second owner review).**
- Severity scale as in most vulnerability tools: CRITICAL 🚨 dark red, HIGH 🔴 red, MEDIUM 🟠
  orange, LOW 🟡 yellow, INFO ⚪ grey (was HIGH orange).
- Triage facts added from data Waldo already collects: attack path from the CVSS vector
  ("network | no auth | no user action"), weakness type from the CWE (names for the common ids),
  and the publish date.
- Icons: 🔖 for the CVE id (🆔 looked like a button), 📈 for EPSS (was the same as CVSS),
  🏛 for CISA KEV (🚨 now marks CRITICAL).
- Discord: a 3 by 3 grid (CVE, CVSS, EPSS / Exploit, Patch by, Why me / Attack, Type, Published);
  PoC and Links are one line each in a field with an empty name.

## ADR-028 – EPSS from the daily file, stored locally, applied to threats

**Date:** 2026-11-27 · **Status:** accepted

**Context.** Rules, the exploit feed and the messages all use EPSS, but nothing filled it. FIRST
offers a per-CVE API (100 CVEs per request) and a daily file with every scored CVE
(`epss_scores-current.csv.gz`, a comment line with the model version and score date, then
`cve,epss,percentile`), published daily in the afternoon UTC.

**Decision.**
- Source type `epss` (role `enrich`) downloads the daily file once per interval (24h, ETag aware).
  The API URL is refused with a hint: thousands of requests for the same data.
- The collector stores the whole file in `epss_scores` (latest day only) and applies it to threats:
  a threat takes the highest score of its CVE identifiers, plus the percentile.
- A new threat takes its score from `epss_scores` when it is built, so it does not wait a day.
- The fingerprint counts EPSS in whole percent; a threat whose fingerprint changes is queued in meta
  `rescore_keys` and re-scored by the next `process()`.
- The first successful EPSS load is history, like any source's first run (ADR-026): threats changed
  only by it are scored as seed.
- Messages show the probability and the rank: "EPSS 42% (top 3%)".

**Consequences.** About 300 000 rows in SQLite (a few MB). EPSS rules (`epss >= epss_high`) now
work on live data, and `resend_on: epss_cross_threshold` has data to act on.

**Revision 2026-11-27 (first live EPSS run).**
- The EPSS rank is shown only for the top 10% of CVEs: "EPSS <1% (top 51%)" said nothing.
- Affected entries follow CVE 5 semantics, checked on the real Red Hat record CVE-2026-120984:
  default "affected" with "unaffected from X" means affected below X and fixed in X; only an entry
  with default "unaffected" and no affected version names a product that is not affected, and it is
  no longer listed. When such a name continues an affected stream ("Keycloak 26.4" affected,
  "Keycloak 26.4.18" unaffected), its trailing version is "Fixed in" and is preferred over package
  builds ("26.4.18-1", "26.4-30"). One line per product, however many packages it lists.

## ADR-029 – GHSA through the REST API, history read over several runs

**Date:** 2026-11-27 · **Status:** accepted

**Context.** The GitHub Advisory Database has reviewed advisories for packages (npm, PyPI, Maven,
Go, Composer, …) with exact vulnerable ranges, the first patched version, CVSS v3/v4 vectors and
CWEs. The REST endpoint `GET /advisories` filters by `updated`, sorts ascending and pages with
cursors in the `Link` header (100 per page); a token without permissions raises the limit from 60 to
5000 requests an hour.

**Decision.**
- Source type `ghsa` reads reviewed advisories updated since the cursor (the newest `updated_at`
  read; first run: `backfill`, default 365 days), at most `max_records` (default 3000) per run.
- One event per advisory: GHSA and CVE ids, a package URL per package (matched against
  `match.purl`), one affected entry per vulnerable range closed by the first patched version, CVSS
  with vectors (source `ghsa`, ranked after the CNA and CISA ADP, before NVD), CWEs, typed
  references. Withdrawn advisories are skipped.
- A run that stops at its cap reports a backlog. Until the source has caught up, every run counts
  as history like a first run (meta `backlog_sources`), so a year of advisories read over several
  runs is never sent as news.
- Affected lines merge several ranges of one package ("keycloak-services >= 26.0.0, < 26.4.18,
  < 25.0.12"); several packages of one product (Red Hat builds) still show once.

**Consequences.** Package-based items need `match.purl` to be found by GHSA alone; for CVEs already
matched through cvelist, GHSA adds fixed versions, CVSS and CWE to the same threat.

## ADR-030 – NVD API 2.0 by modification windows

**Date:** 2026-12-01 · **Status:** accepted

**Context.** CNA records often have no CPE; NVD adds CPE match criteria with version ranges, its
own CVSS and CWE, and tags references (Patch, Vendor Advisory, Exploit, Mitigation). The API pages
by `startIndex` (up to 2000 per page) inside a `lastModStartDate`/`lastModEndDate` window of at most 120
days; 50 requests per 30 s with a key, 5 without.

**Decision.**
- Source type `nvd` reads CVEs modified in a window that starts at the cursor (first run:
  `backfill`, default 14 days) and ends at most 120 days later or now; the cursor keeps the window and
  the index in it, so a run capped by `max_records` (default 20000) resumes inside the window.
- Until the windows reach the present the source reports a backlog: its runs are history (ADR-029).
- Only `nvd@nist.gov` scores are taken (source `nvd`, ranked last); the CNA's come from cvelist.
- Vulnerable CPE matches become one affected entry per vendor:product, with ranges; more than three
  single versions collapse into one span (PAN-OS lists 52 builds for CVE-2024-3400).
- Rejected CVEs are skipped. Pauses between pages follow the rate limit (0.7 s with a key, 6.5 s
  without).
- Pages of 500 CVEs with a 64 MB cap (`max_mb`): a page of 2000 with every CPE criterion is tens of
  MB, beyond the 8 MB default of other sources (found on the first live run).

**Consequences.** Items with `match.cpe` are found for CVEs whose CNA gave no CPE. NVD re-analyses
old CVEs every day; a new CPE match for an old CVE is capped to LOW by the `age_days > 30` rule
unless it is exploited, so it reaches the digest, not an instant message.

## ADR-031 – Daily digest, and every message says whether it is news

**Date:** 2026-12-02 · **Status:** accepted

**Context.** Routes send MEDIUM, LOW and INFO (and batch items such as the kernel) to the digest,
but nothing sent it: those findings waited unseen. Sources also change old CVEs every day (NVD adds
CPE, KEV adds an entry), and a finding for a 2019 CVE must not read like fresh news.

**Decision.**
- `schedule.digest` (cron, in `schedule.timezone`) decides when; a digest is owed per channel when
  the latest scheduled time is after that channel's last digest (meta `digest.last:<ref>`). Missed
  slots (Waldo was down) are caught up once, not once per slot. Cron is parsed by `waldo.cron`
  (five fields, lists, ranges, steps; the validator now rejects bad expressions at load time).
- Layout: header with counts; "New CVEs" and "Updated records" sections; highest level first, the
  worst CVSS first inside a level; more than three findings of one product fold into one line with
  the count, the worst CVSS and three links. Long digests split into at most four messages.
- All notifications of a digest are marked sent only after every part went out. A finding that was
  raised and sent instantly meanwhile is not repeated: its digest row is dropped.
- `waldo digest` shows what the next digest holds; `--send` sends it now.
- Every finding carries its novelty: "new" when the CVE was published at most 14 days before Waldo
  found it, otherwise "updated". Instant messages and the digest say so: "🆕 New CVE | published …",
  "🔁 Updated record | published Mon 4 Mar 2019" with "✏️ What changed: NVD updated it; matched by
  CPE microsoft:windows_server_2016", or "⬆️ Level raised: LOW → HIGH: in CISA KEV". Dates outside
  the current year show the year.

**Consequences.** Nothing routed to the digest is lost any more. The novelty is derived from the
publish date and the latest source event; it needs no new storage.

**ADR-029 revision 2026-12-02 (first live digest).** GHSA packages matched by alias through their
names: `spring-data-mongodb` hit MongoDB, `spring-integration-redis` Redis, `@zereight/mcp-gitlab`
GitLab – a package has no vendor, so the vendor gate never applied. Vendorless ecosystem packages
now match through `purl` only, as this ADR intended. `MATCHER_VERSION` (part of the watchlist hash)
was bumped, so every threat is matched again as `rematch`: findings that lost their match and were
not sent yet are deleted with their queued digest rows; nothing old is announced. For grouped items
("Grafana / … / Filebeat") the product shown is taken from CPE and purl evidence too ("Kibana").

**ADR-021 revision 2026-12-02 (matcher version 3).** The packages fix did not clear MongoDB, Redis,
RabbitMQ, OpenSSH and Google Workspace: those threats had only NVD events still awaiting analysis –
no CPE, no vendor, only the description ("… Spring Data MongoDB …"). An event without a product was
treated like news, so its whole text matched aliases with no vendor gate. Records of kind `vuln`
(cvelist, NVD, GHSA, KEV) are now always structured: free text in them counts only when their vendor
passes the item's `vendors`; news and advisory feeds keep free-text matching. A CVE known only from
an unanalysed NVD record waits for its CNA record (vendor) or NVD's CPE. Checked on the real records
of CVE-2026-59342/59362/59365/141426 (no match) and CVE-2026-120984, the kernel NVD record (still
matched).

## ADR-032 – `waldo service`: generated launchd and systemd user units

**Date:** 2026-12-03 · **Status:** accepted

**Context.** Waldo ran only while a terminal ran `waldo run`, so the 09:00 digest and night-time
instant alerts were missed. The owner runs it on a Mac now and later on Kali or Ubuntu, and wants it
to work without Docker too. The static templates in `deploy/` assumed `uv tool install` and the
per-OS config directory; the real setup is a checkout with `config/` and `.env` in it.

**Decision.**
- `waldo service show | install [--load] | restart | status | uninstall [--unload]`.
- The unit is generated from the current invocation: the running `waldo` executable (a checkout's
  `.venv/bin/waldo` under `uv run`), `--config-dir`, `--data-dir`, `--env-file`, all absolute.
- macOS: a LaunchAgent (`RunAtLoad`, `KeepAlive` on failure only, `ThrottleInterval` 60, umask 077),
  logs through the new `--log-file` option (rotated at 10 MB, five files, mode 0600).
- Linux: a systemd user unit (`ExecStartPre` validates the config, `Restart=on-failure`,
  `RestartPreventExitStatus=3`), logs to the journal; `loginctl enable-linger` for servers.
  Arguments are quoted for `ExecStart=` and `%` is doubled.
- Waldo writes the file and prints the load commands; it runs `launchctl`/`systemctl` only with
  `--load`/`--unload`. An existing file is kept as `.bak`, never deleted.
- The hardened system-wide unit (`deploy/systemd`) and Docker stay for servers.

**Consequences.** One command per machine; moving the checkout or the config means running
`service install` again.

## ADR-033 – Quieter after a patch day: counted updates, grouped bursts, old KEV capped

**Date:** 2026-12-06 · **Status:** accepted

**Context.** The first service cycle after two days off: 999 live findings – 34 instant (22 of
them Veeam, one patch day), 965 in one digest, 384 of those LOW updates of old records (NVD added
CPE to old Windows, kernel and SQL Server CVEs), and CVE-2019-2215 as CRITICAL because an old KEV
entry newly matched Ubuntu.

**Decision.**
- `digest.list_updated_from` (default MEDIUM): updated old records below it – not exploited, level
  not raised – are only counted in the digest ("🔁 +384 updated old records below MEDIUM").
- `grouping.min_findings` (4) and `grouping.max_level` (HIGH): that many instant findings of one
  item and level in one cycle go as one message per channel (exploited first, then the highest
  CVSS, 15 lines and a count); CRITICAL and escalations keep their own messages. The per-cycle cap
  counts messages, not findings.
- New rule field `kev_age_days`; the example modifier caps at HIGH a CVE over a year old that has
  been in KEV for more than 30 days. A fresh KEV addition still scores CRITICAL.

**Consequences.** All three are settings in rules.yaml; setting `list_updated_from: INFO`,
`min_findings` very high or removing the modifier brings back the previous behaviour.

## ADR-034 – The Wazuh fleet: read-only inventory, exploitation signals, own channel

**Date:** 2026-12-06 · **Status:** accepted

**Context.** Wazuh's vulnerability detector knows which packages are installed and vulnerable on
each agent but not which of those CVEs are exploited; Waldo knows that (KEV, exploitation,
public exploits, EPSS) but only for the watchlist. Waldo stays a separate tool: no sync, no
writes, nothing in Wazuh depends on it.

**Decision.**
- New source type `wazuh` (kind and role `fleet`, off by default). It reads
  `wazuh-states-vulnerabilities-*` (Wazuh 4.8+, 4.14 schema) as an indexer user that can only read
  that index pattern. TLS through the indexer's own CA (`ca_file`). Errors never echo the request,
  which carries the credentials.
- Revised the same day after the first real fleet: 1 035 401 detections. Nothing reads the whole
  index. The indexer counts agents, CVEs, detections and the 500 most widespread vulnerable
  packages (aggregations, one request); documents are read with the scroll API, only the fields
  used, and only for the CVEs Waldo has a signal for (KEV, exploitation, public exploit or PoC,
  EPSS ≥ `min_epss`), in terms queries of 10 000 CVEs. The package inventory index is not read.
- Each run replaces `fleet_vulns`, `fleet_package_stats` and meta `fleet.stats`; the fixed version
  comes from `vulnerability.scanner.condition` ("Package less than X").
- Instant alerts to `rules.fleet.channels` when a CVE on the fleet has a signal from
  `alert_on` (default kev, exploited, weaponized, epss ≥ `min_epss`): one message per CVE, the
  strongest new signal as the headline and the others listed; a later, stronger signal is a new
  message. The first snapshot is history (no alerts), as with any source (ADR-026).
- A daily fleet digest on `schedule.digest` and a weekly report on `schedule.weekly`: CVEs with
  exploitation signals, the most widespread vulnerable packages, and – weekly – widespread
  vulnerable packages on at least `suggest_min_hosts` hosts that no watch item covers. `waldo fleet suggest` prints
  them as watchlist YAML; nothing is added automatically.
- `show_hosts: false` keeps host names out of messages (counts only).

**Consequences.** Fleet messages go to their own Telegram topic and Discord channel and never mix
with the watchlist findings. Alerts reflect Waldo's own knowledge: a CVE that Waldo has not seen in
any source has no signals except EPSS, so it shows up only in the digest's package counts. A CVE
that gains a signal is read from the indexer at the source's next run (`interval`).

## ADR-035 – Commands run between service cycles; failed sources retried sooner

**Date:** 2026-12-10 · **Status:** accepted

**Context.** The service held the single-writer lock for its whole life, so `waldo collect` or
`waldo fleet digest --send` failed while it ran. A source that failed because its network was
down (an SSH tunnel to the Wazuh indexer) waited a full `interval` after the network came back.

**Decision.**
- Two locks: `waldo.lock`, held by the service for its life (one service per data directory), and
  `waldo.work.lock`, held while the database is written – by the service during a cycle, by a
  command while it runs. A command that finds a cycle running waits for it, up to 15 minutes.
- A source whose last run failed is due again after `min(interval, 15 min)`.
- Connection errors of the Wazuh source are fetch failures, not parse failures.

**Consequences.** Manual commands no longer need the service stopped. A source that keeps failing
is tried every 15 minutes and logs a warning each time.

## ADR-036 – Fleet: kernels that are installed but not running are left out

**Date:** 2026-12-10 · **Status:** accepted

**Context.** Wazuh evaluates every installed kernel package, including the old ones left after
upgrades, and has no setting to consider only the running kernel (Wazuh 4.x). On the first real
fleet, kernel CVEs topped the list on 26–28 hosts mostly through such packages.

**Decision.** The Wazuh source also reads `wazuh-states-inventory-system-*` (one document per
agent, `host.os.kernel.release`, the `uname -r` of the running kernel). A detection in a versioned
kernel package (`linux-image-<release>`, `linux-modules[-extra]-<release>`, RPM `kernel*`) whose
release is not the running one is stored with `inactive_kernel = 1` and left out of alerts, digests
and `waldo fleet show`; the digest says how many were left out. Meta-packages (`linux-aws`,
`linux-image-generic`) are kept. Without read access to that index nothing is filtered and the
output says so.

**Consequences.** Booting an old kernel again makes its CVEs count at the next run. The indexer's
"most widespread packages" are still counted over all kernels.

## ADR-037 – Done, Snooze and Mute buttons in Telegram

**Date:** 2026-12-11 · **Status:** accepted

**Context.** Waldo could not know whether a finding was handled, so it could not remind about the
ones that were not, and one noisy product could only be silenced by editing the watchlist.

**Decision.**
- A single security finding in Telegram gets a row of callback buttons under its links:
  Done (state `acked`), Snooze (`rules.reminders.snooze`, 7 days) and Mute (the watch item,
  `rules.reminders.mute`, 30 days). The pressed button is replaced by what was done, by whom,
  and an Undo. Grouped messages have no buttons. `channels[].actions: false` turns them off.
- The service long-polls getUpdates in a background thread (25 s), so a press is answered within
  seconds, also between cycles. It accepts callbacks only from the configured chat and, with
  `actions_from`, only from those Telegram user ids. The callback data is `w1:<verb>:<finding id>`.
- Mute: instant messages of the item below CRITICAL are dropped while the digest still lists
  them; CRITICAL always comes through.
- Because getUpdates hands each update to one reader, the poller also reads messages and keeps
  the chats and topics it sees; `waldo telegram discover` shows them.
- The same actions from the command line: `waldo finding done|snooze|undo <#>`, `waldo mute`.
- Discord webhooks cannot carry buttons; Discord users use the CLI.

**Consequences.** A finding whose level rises is reopened (escalation sets it back to notified).
The bot must not have a webhook set; if it does, the poller logs it and retries every 10 minutes.

## ADR-038 – Patch reminders, the weekly report and watchlist suggestions

**Date:** 2026-12-11 · **Status:** accepted

**Decision.**
- Overdue = a live watchlist finding at or above `rules.reminders.min_level` (HIGH), not Done,
  not snoozed, not muted, past the earlier of `rules.sla` for its level (counted from when Waldo
  found it) and the CISA KEV due date.
- On the Wazuh fleet the same deadline counts from when Waldo first saw the CVE on a host
  (`fleet_first_seen`), the level comes from CVSS, and a CVE stays overdue until Wazuh no longer
  finds it: the fleet itself is the proof, no button needed. The fleet digest counts them, the
  weekly fleet report lists them.
- The weekly report (`rules.weekly_report.channels`, `schedule.weekly`): the week's findings by
  level, marked done, overdue with their `#` for `waldo finding done`, source health, and a
  second message with watchlist suggestions as paste-ready YAML. The first run only starts the
  schedule; `waldo report --send` sends one now.
- Suggestions from three angles: vulnerable packages on many fleet hosts (Wazuh), exploited
  products of vendors already in the watchlist, and products added to CISA KEV in the last 30
  days. Covered products are skipped; `waldo suggest --dismiss <key>` hides one for good.
  Nothing is added automatically.

## ADR-039 – Your versions: from the Wazuh inventory and the watchlist

**Date:** 2026-12-11 · **Status:** accepted

**Context.** `version_verdict` existed in the rules (`not_affected` caps a finding at INFO) but
was never computed: no item had a `deployed.version`, and nobody wants to maintain 90 versions.

**Decision.**
- The Wazuh source also counts every (package, version) of `wazuh-states-inventory-packages-*`
  with its host count (a paged composite aggregation, no documents).
- A package belongs to a watch item when it is listed in `match.packages`, or its name or family
  equals the item's name or id or fully matches an alias. A partial match is not enough, and
  language bindings (python3-docker) never belong to the product (Docker).
- Verdict: `affected` when Wazuh found the CVE in one of the item's packages (distro-aware) or an
  installed upstream version lies in an affected range of the item's own product;
  `not_affected` only when every installed version is at or above every range's upper bound;
  otherwise `unknown`. Debian epochs and revisions are dropped before comparing, so a backported
  fix may still read as affected – the safe direction.
- Messages show the versions as "🖥 Yours: 9.0.58 on 3 hosts – in the affected range".
- When an item's versions change, its findings are scored again. `waldo fleet versions` shows
  what was mapped to what.

## ADR-040 – waldo doctor

**Date:** 2026-12-11 · **Status:** accepted

Read-only checks of what breaks quietly: env file permissions, GitHub token validity and expiry,
the NVD key, Telegram bot, chat, topics and webhook (which would stop the buttons), Discord
webhooks (GET only), the Wazuh indexer's certificate expiry and read access per index, active
sources that run but bring nothing new for weeks, the service, the last cycle, disk and backups.
Exit 1 when any check fails.

## ADR-041 – Daily database backups within a budget

**Date:** 2026-12-11 · **Status:** accepted

The first cycle of each day copies the database with SQLite's online backup API and gzips it into
`<data dir>/backups` (0600). Kept: 7 daily copies, the Monday copies of 4 weeks, and never more
than `max_mb` (500) in total – the oldest go first, the newest always stays. On by default;
`rules.yaml → backup` changes it. `waldo backup` lists, `waldo backup --now` makes one.

## ADR-042 – Version probes, and versions per product

**Date:** 2026-12-11 · **Status:** accepted

**Context.** Software in /opt (Jenkins, Keycloak, Uptime Kuma) is no package, so Wazuh does not
see it. And the first run of ADR-039 showed items that cover several products (TeamViewer and
AnyDesk in one item) or catch helper packages (java-common).

**Decision.**
- `deployed.probe` asks the service its version over HTTP every 6 hours: a header (Jenkins
  `X-Jenkins`), a JSON field (Grafana `/api/health`, Nextcloud `/status.php`) or a regex on the
  page. GET only, no credentials, TLS verified. The answer wins over `deployed.version`; a failed
  probe keeps the last known version and shows in `waldo doctor`. `waldo fleet probe` asks now.
- An installed package is compared only with the affected entries of its own product: the
  package's name words must all appear in the entry's vendor/product name. `match.packages`, when
  set, is the complete list of the item's packages (no guessing).
- `not_affected` needs every relevant version to be past the end of a range of its own line
  (9.0.99 after "9.0.0 to < 9.0.99"); a version below every range proves nothing (it may be
  another product with the same name) and stays `unknown`.

## ADR-043 – The email channel

**Date:** 2026-12-11 · **Status:** accepted

**Decision.** Email channels send over SMTP (STARTTLS, TLS or plain, with login), as a
multipart mail: the same text as Telegram in HTML plus a plain-text part, link buttons as a line
of links (the Telegram-only buttons are left out). Subject: `[Waldo] ` and the first line.
Instant findings, digests (one mail, no 4096 limit), the weekly report, fleet and exploit posts all
go to email channels named in their routes. Errors never carry the password. `waldo doctor` logs
in without sending; `waldo test-notify` sends a sample.

Instant notifications older than 48 hours and digest rows older than 8 days are dropped instead of
sent: a channel that could not send for long (an email route before SMTP was set) must not
deliver weeks of old alerts at once.

## ADR-044 – Internet exposure, passively

**Date:** 2026-12-11 · **Status:** accepted

**Context.** `exposure: internet` in the watchlist was a guess. What is reachable from outside
can be learned without touching a host: every certificate a name got is public (Certificate
Transparency), and Shodan's InternetDB answers from scans it already made.

**Decision.**
- `rules.exposure.domains`: once a day (`every`), names from crt.sh (CertSpotter when crt.sh
  fails), wildcards dropped, `include` / `exclude` applied, at most 5 000 names; their IPs from
  DNS; for the public ones, InternetDB's ports, CPEs, CVEs and tags. Nothing is scanned.
- A watch item whose product (by CPE vendor:product or alias) shows on a public IP counts as
  `exposure: internet` in the rules, so the existing rule raises its CVSS ≥ 9 findings to HIGH.
  Items whose exposure changes are scored again.
- Alerts to `rules.exposure.channels` on a new open port or a new CVE that Shodan lists on one of
  your IPs; CDN addresses are not alerted; the first run is history. The weekly report counts it;
  `waldo exposure [--refresh]` lists it.
- What leaves the machine: domain names to crt.sh / CertSpotter, IPs to InternetDB, host names to
  the DNS resolver. InternetDB is free for non-commercial use, which covers using it inside a
  company; Shodan's CVEs are version-based guesses, a lead to check, not proof.

## ADR-045 – Release watch and end-of-life warnings

**Date:** 2026-12-11 · **Status:** accepted

**Decision.**
- Items with `releases` are checked every `release_defaults.interval` (6 h): GitHub releases
  (tags when a project publishes none; ETag, so an unchanged list costs no rate limit; drafts
  never, pre-releases only with `include_prerelease`), Docker Hub tags that look like versions,
  or `version_re` on a web page.
- A new version is major, minor or patch against the highest one known before it; a patch of an
  older line (26.0.8 after 26.4.0) is a patch. Notes that name a CVE or say security /
  vulnerability make it a security release; a CVE of an open finding of the item sets
  `release.fixes_open_finding` and the message names the finding's `#`.
- The level comes from `rules.release`; `notify` per item filters the kinds (a release that
  fixes an open finding always passes). Instant routes with `domain: release` get it now;
  digest routes put it in the weekly report. The first look at an item is history.
- Items with `eol` (endoflife.date; when its API is unreachable – a DNS filter blocking the
  `.date` zone – the same open data from the project's GitHub repository): for each release line you run (installed versions, probes,
  `deployed.version`, or `eol_cycles`) a warning at 90, 30 and 0 days before its end of support,
  once each, with the latest version. `waldo releases [--check]` lists and checks now.
- Releases are not threats: they live in their own table, not in findings.

## ADR-046 – Attacked now: a honeypot signal

**Date:** 2026-12-11 · **Status:** accepted

**Context.** KEV says a CVE was exploited at some point, EPSS that it probably will be. Neither
says "this is being thrown at the internet this week", which is what decides whether an old,
deferred patch becomes today's work.

**Decision.**
- Once a day Waldo reads OffSeq's Mirage honeypot feed (`mirage.offseq.com/feed/cves.json`,
  free, no key, CC BY 4.0 – attribution: OffSeq Cybersecurity) into `attack_signals`: per CVE
  the number of attacks, attacker sources and the last time seen. Only CVE identifiers are
  downloaded; nothing about us is sent.
- A CVE is **attacked** when it was seen within 7 days with at least 10 attacks. `attacked` is a
  rule context field (a security field, so a rule on it applies to every match) and a fleet
  signal 🎯 in `fleet.alert_on` by default; `rules.example.yaml` raises attacked matches to HIGH
  and keeps the "not in our version / no exploit" downgrades away from them.
- Threats whose state changes are scored again. The first load is history: matched threats are
  scored as `seed` (no messages), and a fleet signal added later (attacked here) is recorded as
  seed on its first snapshot, so turning it on does not flood the channels with years-old CVEs.
- A failed download keeps the previous table and is retried on the next cycle.

**Consequences.** Coverage is what one honeypot fleet sees: a CVE missing from the feed is not
"safe", and appliance-only bugs that honeypots do not emulate rarely show up. The signal adds
urgency to what already matched; it never creates a match by itself.

## ADR-047 – SBOMs: the software inside applications

**Date:** 2026-12-11 · **Status:** accepted

**Context.** Wazuh's inventory is OS packages. Software deployed into `/opt`, container images and
language dependencies (the jars of Keycloak, the node modules of n8n) are invisible to it, and
that is where Log4Shell-type problems live. Hand-written `deployed.version` does not scale and goes
stale.

**Decision.**
- Waldo reads CycloneDX JSON, as made by syft, from four places: a folder next to the config, a
  file a server writes itself read over SSH (`ssh host cat -- path`, a dedicated key with a forced
  command on the server, docs/sbom.md), HTTPS URLs (optional Bearer token from .env), and
  container images it scans itself with syft. Every 6 h; an unchanged document (sha256) is skipped,
  a removed one is forgotten. SBOMs are untrusted data: capped at 100 MB, parsed as JSON, never run.
- A component is a watch item only by purl base (`match.purl`), the item's exact name or id, or
  `match.packages` – not by alias, because one application lists hundreds of libraries and
  `keycloak-core` is not Keycloak. Matched components are installed versions for ADR-039.
- Versioned purls go to OSV's batch API at most once a day each; advisory details (aliases,
  severity, first fixed version) are kept and refreshed weekly. Only package names and versions
  leave the machine. `osv: false` turns this off.
- Signals come from what Waldo already knows about the CVE alias: attacked now (ADR-046), CISA
  KEV, exploited, EPSS. A component with an attacked / KEV / exploited advisory is an instant
  alert to `sbom.channels`, once per (component, advisory); at most 20 messages a run. The first
  run is history. Everything else is in `waldo sbom`, the weekly report and the dashboard.
- Vulnerable components no watch item covers become watchlist suggestions with their purl.
- `waldo doctor` warns about SBOMs older than `max_age` (14 days) and about `images` without syft.

**Consequences.** Coverage is as good as the SBOM: syft reads what is on disk, so a binary
without package metadata is missing. OSV advisories for distro packages (pkg:deb) overlap with
Wazuh; the SBOM view is meant for what Wazuh cannot see. Advisories are not threats: they stay in
their own tables and do not create findings, only alerts, report lines and suggestions.

## ADR-048 – A dashboard for management

**Date:** 2026-12-11 · **Status:** accepted

**Context.** Messages serve the person who patches. Management needs another view: is the
backlog shrinking, what is the worst thing on our hosts, what is exposed – on one page, without
Telegram or a terminal.

**Decision.**
- `waldo dashboard` writes one self-contained HTML file (inline CSS, SVG and a few lines of JS for
  tooltips; no CDN, fonts or other requests). The service rewrites it once a day and right after
  the weekly report, to `<data dir>/dashboard.html` (or `dashboard.path`), mode 0600, atomically.
- Top: stat tiles – overdue patches, overdue on the fleet, attacked now and CISA KEV on our hosts,
  CVEs on public IPs, exploited SBOM components – each with the change against 7 days ago and a
  "needs action / clear" state with a text label, never colour alone.
- Then two charts: findings found (high and above) and marked done per week, and the overdue
  count per day. Each has a table view. Weekly counts come from findings; the overdue line needs
  history, so every run stores one value per metric and day in `dashboard_history`.
- Then the lists behind the numbers: top fleet risks (with host names unless `show_hosts: false`),
  overdue patches, public IPs with Shodan CVEs, vulnerable SBOM components, end of support.
- Light and dark follow the viewer's system setting; colours come from a CVD-checked palette.

**Consequences.** The page is a snapshot, not a live app: it says when it was made. The overdue
line starts on the day the dashboard first ran. Sending the file to a channel is not done yet:
it names hosts, so where it goes is a deliberate choice.

## ADR-049 – End-of-life messages per product, without distro builds

**Date:** 2026-12-11 · **Status:** accepted

**Context.** The first live EOL check sent one message per release line: nginx 1.18, 1.21, 1.24
and 1.28 in four messages, each with the same "Yours" line, the same version twice (nginx and
nginx-common), and "Latest: 1.18.0" for a line that ended in 2021. Most of those lines were Ubuntu
packages, which Canonical keeps patching after upstream support ends. The Redis line also listed
the Python client (pypi `redis` 3.5.3) as Redis.

**Decision.**
- One message per product and run, listing every line you run that crossed a mark (90, 30, 0
  days): its end date and the versions on it with host counts, each version once.
- "Move to" names the newest supported line with its latest version and end date.
- Distribution builds (`ubuntu`, `+debNuM`, `dfsg`, `buildN`, `.elN` in the revision) are left out
  and named in one line: their support follows the OS release. Builds from a vendor's own
  repository (`1.30.7-1~noble` from nginx.org, `nodesource`, `rl1`) count.
- Wazuh language packages (pypi, npm, gem, …) keep their ecosystem in the name (`pypi:redis`,
  `npm:@types/node`) and map to a watch item only when `match.packages` lists them that way.
- Release messages no longer repeat the kind in the reason line.

**Consequences.** Marks already recorded in `eol_warnings` are not sent again. An Ubuntu release
reaching its own end of standard support is the `ubuntu` item's EOL warning.

## ADR-050 – Bot commands and the dashboard as a file

**Date:** 2026-12-11 · **Status:** accepted

**Decision.**
- The Telegram poller (ADR-037) also answers commands: `/status` (the dashboard tiles with the
  change over 7 days, this week's found / done, source health), `/overdue` (the ten most overdue
  patches with finding numbers), `/dashboard` (the page as a file, into the same topic), `/help`.
  The answer goes to the thread it was asked in, as a reply.
- Who may ask: the chat of a Telegram channel with `actions: true`, and only `actions_from` users
  when that list is set – the same rule as for the buttons. Others get no answer (logged).
  `/cmd@other_bot` is ignored; the bot's own name is read once with getMe and kept.
- Commands only read. Changing state stays with the buttons and the CLI.
- `dashboard.channels` (empty by default) sends the page as a file with the weekly report, to
  Telegram (sendDocument) or Discord (webhook attachment). It names hosts: where it goes is a
  deliberate choice, so it is off until set.

## ADR-051 – RSS and Atom feeds: vendor advisories, CERTs, news

**Date:** 2026-12-14 · **Status:** accepted

**Context.** Ten feeds in `sources.yaml` (Fortinet PSIRT, MSRC, Atlassian, Ubuntu USN, GitLab,
CERT-UA, CISA advisories, BleepingComputer, The Hacker News, watchTowr) had no parser and were
hidden. Vendors and CERTs often publish before the CVE record is complete; news is the earliest
public sign that something is exploited.

**Decision.**
- One `rss` source type reads RSS 2.0, RSS 1.0 and Atom with ETag / Last-Modified. Each entry is
  one event: title, plain-text summary (HTML removed, double escaping undone), link, date, CVE ids
  and vendor ids (FG-IR, USN, ICSA, AA, GHSA, DSA, RHSA). At most `max_entries` (100) per run.
- Feeds are untrusted XML: a document that declares entities is refused before parsing, so there
  is no entity expansion and no external entity; size is capped by the HTTP layer.
- `kind: advisory` (vendors, CERTs) is correlated with the CVE records it names and matched like
  any advisory; an entry without a CVE becomes its own threat and may match by text.
- `kind: news` keeps only entries that name a CVE. News never creates a match: the matcher ignores
  it. It adds a reference and its title feeds the "source reports active exploitation" signal.
  Before this, a news headline could match a watch item by a word in it.
- A feed added later is history on its first run (ADR-026): nothing old is sent.

**Consequences.** Advisory entries without a CVE id can match by text, as GHSA-less vendor posts
did by design (ADR-020); a noisy feed is switched off with `active: false`.

## ADR-052 – Editing the watchlist from the command line

**Date:** 2026-12-14 · **Status:** accepted

**Decision.** `waldo watch list | add | off | on | remove | set-version`. watchlist.yaml is the
owner's file, full of comments, so it is edited as text and never re-serialised: an item is
appended after the last one, removed by its own lines, a version is one line in `deployed`. Every
change is validated by loading the whole configuration from a temporary copy, shown as a diff,
and written only with `--apply`, with a timestamped backup (the newest five are kept).
`waldo watch add <id> --suggestion <key>` takes an item from `waldo suggest`.

## ADR-053 – Leaked secrets and internal names

**Date:** 2026-12-14 · **Status:** accepted

**Context.** Credentials and internal host names leak through personal GitHub repositories,
forgotten test projects and old commits on the company GitLab. The owner wants to know before
someone else does, without posting the findings anywhere public.

**Decision.**
- `leaks:` in rules.yaml, off when absent. Three places, each optional:
  - **GitHub**: code search for `keywords` (domains, internal names) every 6 h with the GitHub
    token. Each matching file is read once per version (blob sha) and checked with built-in rules
    (private keys, cloud and chat tokens, credentials in URLs, password assignments without a
    placeholder). A file that names you and holds a secret is `secret`, otherwise `mention`.
    Code search sees default branches of indexed repositories only, about 10 searches a minute.
    `exclude_repos` hides your own public code.
  - **GitLab**: every project a read-only token (`read_api`, `read_repository`) sees, mirrored into
    the data folder and scanned with gitleaks over all branches and the whole history; again only
    after new activity, within `budget_minutes` per cycle. The token reaches git through
    `GIT_ASKPASS` from the environment, never in a URL, a file or a log.
  - **Web** (off by default, `web: true`): one GET per own host name from `exposure` for
    `/.git/HEAD` and `/.env`. This is the only active check in Waldo and it touches only your names.
- A secret value is never stored, logged, sent or tried. Waldo keeps where it is, the rule, the
  author and commit, and a masked preview (first three characters and the length).
- Results are private: only `leaks.channels` (default: none, the terminal only) and `waldo leaks`.
  They are not part of the dashboard, the weekly report or the shared topics. The first run of each
  place is a baseline: one summary message, the list in `waldo leaks`.
- `waldo leaks run [github|gitlab|web] [--project group/name]`, `waldo leaks scan <folder>`
  (one-off gitleaks of a local folder or clone, printed and not stored), `waldo leaks dismiss <id>`.

**Consequences.** GitHub code search misses history and unindexed forks. The first GitLab pass
over a large server takes days by design. Mirrors take disk space in the data folder (projects
over `max_repo_mb` are skipped and named in `waldo doctor`).

## ADR-054 – A public repository, your setup outside it

**Date:** 2026-12-14 · **Status:** accepted

**Decision.** The code is published under MIT. Personal configuration and `.env` move to
`~/.config/waldo`; the database, backups and mirrors stay in the data folder. Four layers keep
private things out: `.gitignore` (config files other than examples, `.env*`, backups, keys), a
gitleaks pre-commit hook, a gitleaks CI job over the whole history, and `scripts/publish-check.sh`
(personal files, gitleaks, and a private word list kept outside the repository). The tests use
`example.com` and neutral paths. Steps: docs/PUBLISHING.md.

## ADR-055 – Two audiences: the watch, and your environment

**Date:** 2026-12-15 · **Status:** accepted

**Context.** "Yours: 1.41.0 on 1 host" appeared in every channel, exposure alerts went to the general
topic, and the weekly report mixed fleet numbers with the watch. The owner wants the general watch
to stand on its own, without Wazuh or anything company-specific, and the environment facts to stay in
private destinations, side by side but not mixed.

**Decision.**
- `environment_channels` in rules.yaml names private destinations. Every destination of `fleet`,
  `exposure`, `leaks` and `dashboard` is private too. A reference without a topic covers the whole
  channel. When the list is empty there is one audience and everything goes everywhere, as before.
- General destinations get CVE messages without the "Yours" line, releases without your versions, the
  weekly report without fleet / exposure / SBOM lines and without suggestions taken from your hosts.
- Private destinations get the same messages with those lines. End-of-life warnings, which are about
  the release lines you run, go only to the private destinations among their routes, or to
  `environment_channels` when none is private.
- Nothing depends on Wazuh: versions from probes and `deployed.version` are environment facts too.

## ADR-056 – Fresh PoCs from GitHub search, every digest line listed

**Date:** 2026-12-15 · **Status:** accepted

**Decision.**
- A `poc_search` source asks GitHub every 30 minutes for repositories created since its last run whose
  name or description names a CVE of this year or the last one; one event per repository, the
  repository as a `poc` reference. Forks, archived repositories and collections (more than three CVEs,
  "awesome", lists) are left out. The exploit feed (ADR-025) picks them up like index entries; their
  stars and dates come from the GitHub API when the index does not list them yet.
- Digests list every finding: folded products list all their CVE links in lines of 20, split into as
  many messages as needed (`digest.max_parts`, 20; email gets everything), paced for Telegram.
  `digest.links_per_group` brings back the short form.
- Leaks (ADR-053): a keyword must appear as a whole name (GitHub search also matches inside longer
  words), a secret counts only within 15 lines of it, documentation counts only unambiguous token
  formats, mentions are listed but never sent, and a run reads at most 400 files.
  `waldo leaks reset <place> --yes` starts a place afresh after a keyword change.
- The service waits for the next cycle by the wall clock, so a laptop that wakes up catches up within
  half a minute instead of after a full interval.

## ADR-057 – Sources that are reachable only sometimes

**Date:** 2026-12-15 · **Status:** accepted

**Context.** Wazuh is reached through an SSH tunnel or a VPN that is not always up. A down tunnel
marked the whole service down in Uptime Kuma and failed `waldo doctor`, although everything else worked.

**Decision.**
- A source can be `intermittent: true`; `wazuh` is by default. Its failures do not count for the
  heartbeat. `waldo doctor` warns while it is down and shows the age of its data, and fails only when
  the data is older than a week.
- The fleet view is a snapshot of the last answer: the weekly report, the dashboard and `/status` add
  "(Wazuh data from 13 Dec)" when it is older than a day.
- docs/wazuh-tunnel.md: an optional autossh + launchd setup that reconnects by itself.
- PoC search (ADR-056) also takes forks with their own pushes after forking and archived repositories;
  a repository naming more than ten CVEs is a collection and is left out. Leaks: test, spec, fixture and
  example files count like documentation, only unambiguous token formats.

## ADR-058 – Ready-made exploits: Metasploit, Exploit-DB, Nuclei

**Date:** 2026-12-15 · **Status:** accepted

**Context.** The rule `matched and exploit_maturity == 'weaponized'` and the fleet signal 💣 never fired:
the three sources that tell a working exploit from a proof of concept were configured without parsers.

**Decision.**
- One parser module, `sources/weaponized.py`, reads one index file per source, with an ETag:
  Metasploit `db/modules_metadata_base.json` (exploit and auxiliary modules), Exploit-DB
  `files_exploits.csv` (official GitLab mirror), Nuclei `cves.json`. One event per module, entry or
  template, with its CVE ids and a link to the module, the Exploit-DB page or the template.
- A Metasploit module, a verified Exploit-DB entry and a Nuclei template are `verified` references and
  raise exploit maturity to `weaponized`. An unverified Exploit-DB entry counts as a PoC. A Nuclei
  template counts too: it means anyone can check, and often trigger, the flaw at internet scale with one
  command.
- All years are read by default, because an old CVE on a fleet host with a Metasploit module is what the
  signal is for (about 3 000 modules and 5 000 templates). `backfill` skips older CVEs if wanted.
- The first run is history (ADR-026). Messages list a ready-made exploit before GitHub PoCs, named
  "Metasploit module", "Exploit-DB 51234" or "Nuclei template".
- Only the index files are downloaded. Exploit code is linked, never fetched or run.

## ADR-059 – The service file must match the config in use

**Date:** 2026-12-15 · **Status:** accepted

**Context.** `waldo service install` writes the paths of the invocation into the service file
(ADR-032). After the config moved to another folder the old service kept starting with the old
`--config-dir`, exited at once with code 2 and was restarted by launchd 280 times; nothing was
collected for five hours and every manual `waldo service restart` restarted the same broken command.

**Decision.**
- `waldo.service.drift` compares the installed file (plist `ProgramArguments`, systemd `ExecStart`)
  with the current invocation: executable, config folder, data folder, env file, and whether each
  still exists.
- `waldo doctor` fails on any difference and names the fix: `waldo service install --load`.
- `waldo service restart` refuses to restart a service whose file differs (`--force` restarts
  anyway); `waldo service status` lists the differences.

## ADR-060 – Pause on battery

**Date:** 2026-12-15 · **Status:** accepted

**Context.** Waldo runs on the owner's MacBook. On battery its cycles (downloads, correlation of
tens of thousands of events) and the bot's long polling cost energy for nothing urgent: the sources
keep cursors, so a later cycle catches up.

**Decision.**
- `rules.yaml → power.pause_on_battery` (off by default). Before each cycle the service asks the
  power source (macOS `pmset -g ps`, Linux `/sys/class/power_supply`); on battery it waits in
  one-minute steps, runs no cycle and the bot poller stops polling. On AC power the next cycle starts
  within a minute.
- Unknown power source (desktop, server, container): never paused.
- Uptime Kuma gets "up, paused: on battery" once per interval: a chosen pause is not an outage.
- `waldo doctor` says "paused: on battery" and the age of the last cycle is a warning, not a failure.
  Manual commands (`waldo collect`, `leaks run` …) are not affected.
- Checking the power source costs one `pmset` call a minute while paused (a few milliseconds).
- `waldo doctor` also reads the service state: "loaded" was reported for a service that launchd kept
  restarting after exit code 2 (ADR-059). Now: running, or a failure with the exit code.

## ADR-061 – SSH tunnel on demand; `waldo service stop | start`

**Date:** 2026-12-15 · **Status:** accepted

**Context.** The Wazuh indexer is reachable only through SSH. A permanent tunnel (autossh under
launchd) is one more process and one more file to keep, it stays up all day, and on a laptop it
would have to follow the power source too (ADR-060). Separately, the owner wants to turn Waldo off
and on without uninstalling it.

**Decision.**
- `tunnel: { ssh_host, remote }` on the `wazuh` source: for each run Waldo starts
  `ssh -N -T -o BatchMode=yes -o ExitOnForwardFailure=yes -L 127.0.0.1:<port>:<remote> <host>`, waits
  up to 20 s for the port, reads and terminates ssh. The URL must be the local end; `ssh_host` is a
  plain Host name from `~/.ssh/config` (never an option), arguments are fixed, there is no shell.
- Batch mode: a key that needs a prompt fails with ssh's own message instead of hanging.
- A port that already answers is used as it is and left alone (a tunnel opened by hand).
- `waldo doctor` opens the tunnel for its checks as well.
- The autossh setup of ADR-057 is dropped from docs/wazuh-tunnel.md: the tunnel on demand replaces it.
- `waldo service stop`: bootout plus `launchctl disable` (systemd: `disable --now`), so Waldo stays off
  after a reboot; `waldo service start` turns it on again. The service file is kept. `install --load`
  enables it too.

## ADR-062 – Digests link the exploit

**Date:** 2026-12-15 · **Status:** accepted

**Context.** A digest line said "Public PoC" without a link; to see the code one had to open the
instant message or run `waldo explain`.

**Decision.** The signal in a digest line links the first exploit, a ready-made one first (ADR-058):
"Public PoC: owner/repo", "Public exploit: Metasploit module". A CVE in a folded product group gets
"(PoC)" or "(exploit)" after its link. When a digest links at least one unverified PoC it ends with
one note: open it only in an isolated VM.

## ADR-063 – Bot commands with buttons

**Date:** 2026-12-16 · **Status:** accepted

**Context.** `/status`, `/overdue`, `/dashboard`, `/help` (ADR-050) were hard to discover and could not
look anything up.

**Decision.**
- New commands: `/menu` (buttons), `/cve <id>`, `/find <word>`, `/fleet [<CVE> | <package>]`, `/exploits`.
  They work in every topic of a chat with an `actions: true` channel and answer in the same topic.
- `/menu` buttons edit the menu message into the answer with a "◀ Menu" button, so a topic does not
  fill up; `/find` lists up to ten open findings with a button per CVE that sends its card.
- `/cve` shows the finding's message as Waldo sent it (without the "Yours" line outside private
  destinations, ADR-055), or what is known about a CVE that matched nothing.
- `/fleet` and `/dashboard` answer only in private destinations, or in a one-to-one chat with the bot
  (a Telegram channel whose chat_id is the user id: nobody else can read it); elsewhere they say why.
  Telegram has no per-topic access: every member of a group sees every topic, so a "private" topic is
  private only as long as the group's members may see the environment.
- `waldo telegram commands --apply` registers the list (setMyCommands, scoped to the chat), so typing
  "/" shows it with descriptions. Explicit: Waldo never changes the bot's settings by itself.
- Same access rule as the buttons (ADR-037): `actions_from`, else ignored without an answer.

## ADR-064 – Tests beyond units: fuzz, failures, every command, dependencies

**Date:** 2026-12-16 · **Status:** accepted

**Context.** Unit tests with recorded fixtures prove the happy paths. Bugs met in use were of other
kinds: a None nobody expected (`watch list`), a feed listing an entry twice, a service file with old
paths.

**Decision.**
- `tests/test_fuzz_sources.py` (Hypothesis): every source of the example config gets random bodies,
  status codes and content types; anything but FetchError / SourceParseError fails. The first run found
  five crashes (cvelist on non-UTF-8, Nuclei and PoC search on non-objects, PoC search on HTTP errors,
  Exploit-DB and EPSS on a stray carriage return); all fixed. `WALDO_FUZZ_EXAMPLES=2000` for a deep run
  (CI does it).
- `tests/test_failures.py`: a whole cycle offline, on timeouts, 500, 429, 403 and garbage must finish
  without a crashed source and still reach Uptime Kuma; a refusing channel keeps the message for a
  retry without leaking the token; a locked database waits instead of failing.
- `tests/test_cli_smoke.py`: `--help` of every command, and every read-only command on an empty store.
- Dependencies: `pip-audit` in CI. The first audit found 30 advisories in filelock 4.2.12; the floor
  is now 4.3.

## ADR-065 – Later PoCs as replies; the logo on plain `waldo`

**Date:** 2026-12-16 · **Status:** accepted

**Context.** The exploit feed posted only the first PoC of a CVE (ADR-025). A second or third one is
often better: another language, a working chain, a detection, a fix of the first.

**Decision.**
- `exploits.followups` (default 5, 0 = off): when new repositories appear for a CVE whose first PoC was
  posted, Waldo sends one reply under that post per cycle and destination, listing the new
  repositories (pinned to a commit, untouched forks left out), "2nd post", "3rd post" … up to the cap.
  Telegram replies in the thread of the first post; Discord webhooks cannot reply, so it is a short
  message of its own; email gets its own mail.
- CVEs whose first PoC was not posted (below thresholds, seeded) get no follow-ups: the thresholds
  still decide what reaches the feed.
- `waldo` without a command prints the logo (on a terminal) and the command list instead of an error.

## ADR-066 – Recorded days: replay and regression

**Date:** 2026-12-16 · **Status:** accepted

**Context.** Unit tests use small hand-made fixtures. A real day brings hundreds of events whose
mixture (a Chrome batch of 236 CVEs, a KEV entry for an old CVE, a news item with a CVE) is where
layout and scoring problems show.

**Decision.**
- `waldo replay export [--since 24h] [--until …] --out day.jsonl.gz` writes the events your sources
  brought in a window, as stored (feed content only). Wazuh is never exported; release events (they
  name your stack) only with `--releases`. Without `--out` it only counts.
- `waldo replay run day.jsonl.gz` runs those events through an in-memory store with the current
  config: findings per level, messages per channel, digest parts. It sends nothing and does not touch
  the real database: the tool for "what would this rules.yaml change have sent yesterday?".
- The store keeps only an event's latest content, so an update of a known record cannot be replayed
  as an update. Each exported event says whether it was `known` before the window; known events are
  stored first as history (silent, like a first run), then the new ones run as one live cycle. The
  replay shows what was new that day; changes to known records are left out, and said so.
- `tests/test_replay.py` replays every `tests/fixtures/replay/*.jsonl.gz` with the example config.
  It checks that every message fits its channel (Telegram's HTML subset and 4096 characters, buttons,
  Discord's embed limits, no mentions, mails build), that digests fit, that the run is deterministic,
  and that the findings equal `<name>.expected.json`; after an intended change of matching or scoring,
  `WALDO_UPDATE_GOLDEN=1` rewrites them.
- Folded digest lines: one paragraph per product in mail; in chat, a long product goes on in lines
  that name it again ("↳ Google Chrome (cont.)") instead of fixed rows of 20 links, and the mail is one
  document rather than the chat parts glued together (which left blank gaps).
- Found on the way and fixed: `doctor` crashed on a GitHub answer that was not the usual JSON; a
  missing Wazuh `ca_file` was a "crashed" source instead of "ca_file not found"; the service check
  called a not yet created data folder missing.

## ADR-067 – Releases: silent notes, routes by type, visible checks

**Date:** 2026-12-16 · **Status:** accepted

**Context.** Keycloak 26.8.3 fixed several CVEs, but its GitHub notes did not name them. Waldo filed
it as a plain patch (LOW), and LOW releases went only to the weekly list: nothing arrived, while an
RSS bot reading the vendor blog posted it. Whether release checks ran or failed was visible only in
the log.

**Decision.**
- A new release is also a security release when an advisory behind one of the item's open findings
  names that version as the fix ("Fixed in: 26.8.3"). It then lists those CVEs and counts as fixing an
  open finding (HIGH with the example rules).
- Release routes take `types` (major | minor | patch | security | eol): every release can go out at
  once and security releases to a place of their own. LOW release messages are silent in Telegram
  where the channel lists LOW in `silent_levels`, as findings are.
- A failed release check is kept (`release.error:<item>`) until a check works again. `waldo doctor`
  lists those errors, products not checked for three intervals, and products never checked.

## ADR-068 – CIRCL sightings; folded products shorter in chat

**Date:** 2026-12-16 · **Status:** accepted

**Context.** CIRCL Vulnerability-Lookup collects sightings: who saw a vulnerability exploited
(Shadowserver honeypots, MISP communities, KEV catalogues) or a PoC published. That is the last
missing exploitation source. Separately, a replay of a real day (ADR-066) showed where the digest
noise is: Chrome / Edge brought 405 CVEs in one day and filled the Telegram digest to its 20 parts.

**Decision.**
- Source type `circl` reads `GET /sighting/?type=…&date_from=…` (public, no account) for `exploited`
  and `published-proof-of-concept`; `seen` (mentioned somewhere) is left out. One event per
  vulnerability and type, the last day read again on the next run. An exploited sighting sets SSVC
  exploitation to *active* (a match is "source reports active exploitation", the fleet gets the
  exploited signal); a PoC sighting sets *poc* and brings the PoC link when it is on GitHub. CIRCL
  events name no product, so they never match by themselves.
- A threat's SSVC exploitation is *active* when any source says so, not only the first by rank:
  a cvelist record saying "none" no longer hides a later observation.
- `digest.links_per_group` now shortens folded products in chat channels only ("+375 more"); the
  mail always lists every CVE. With 30, the recorded day's Telegram digest goes from 20 parts to 7.
- Keycloak's 8 HIGH of that day are the advisories behind 26.8.3, HIGH by the crown-jewel rule
  (CVSS >= 7); grouping sends them as one message. Not noise by the owner's own rules.

## ADR-069: Fleet alerts after a new source, trusted CIRCL reporters, grouped alerts

**Date:** 2026-12-16 · **Status:** accepted

**Context.** CIRCL's first run marked many old CVEs as exploited. The fleet treated each new
(CVE, exploited) pair as news: 42 alerts in one minute, one message per CVE. Many came from
CIRCL sightings reported by Telegram channels and social media, hacktivists among them, so they
are claims and not observations. The messages were also hard to read: the header named neither the
CVE nor the product, kernel CVEs began with the stock line "In the Linux kernel, the following
vulnerability has been resolved:", the text was cut mid-sentence, and nothing said who reported
the exploitation.

**Decision.**
- CIRCL: an `exploited` sighting counts only from Shadowserver honeypots or CIRCL's
  known-exploited catalogue, and a PoC sighting only with a GitHub or GitLab link. Other reporters
  are left out. The event's summary names who reported it.
- A source that brings its history (first run, or a backlog read over several runs) also marks the
  fleet's next look as history: the fleet records its new signals silently, as on the first
  snapshot. That cycle can hide a genuinely new signal from another source too. It is logged.
- `waldo source reset ID --yes` removes a source's events and links, rebuilds the threats they
  touched from the remaining events, and makes the source's next run read its history again,
  silently.
- Fleet alert layout: signal and CVE in the header, one clean line from the title (kernel preamble
  removed, first sentence, cut at a word), package and host count, hosts, CVSS/EPSS, other signals,
  "Source:" with links (CISA KEV, CIRCL with the reporter, CISA SSVC), "Fixed in".
- Several new alerts in one cycle go out together, a short block per CVE with the strongest first,
  split at 3500 characters. One alert keeps the full card. At most 40 per cycle. Discord embed
  titles show plain text and link to the CVE.

## ADR-070: OSV fills in the fixed version for fleet detections

**Date:** 2026-12-16 · **Status:** accepted

**Context.** Wazuh knows that a CVE is on a host, but often not which version fixes it: language
packages (PyPI, npm) and many kernel detections have no "Package less than X" condition. Fleet
alerts then end without "Fixed in", which is the one line an admin acts on. The `osv` source was in
the example config but had no implementation.

**Decision.**
- Source type `osv` (role `enrich`). The collector hands it the fleet detections that have no fixed
  version and no recent answer. It answers each one with fixed (and the version), no fix yet, or
  unknown, stored in `fleet_fixes`.
- Debian and Ubuntu: one request per CVE for the distribution's record (`UBUNTU-CVE-…`,
  `DEBIAN-CVE-…`), read for the host's release (`Ubuntu:22.04:LTS`, then its `Ubuntu:Pro:` variant;
  `Debian:12`). Wazuh reports binary packages and OSV source packages, so kernel binaries map to
  source packages by flavour and series: `linux-image-6.8.0-1021-aws` → `linux-aws-6.8`,
  `linux-aws`, `linux`. The fixed version must belong to the installed series, so a jammy host on
  the 6.8 kernel does not get jammy's 5.15 fix.
- Language packages: `POST /v1/query` with ecosystem, name and installed version. The advisory that
  names the CVE gives the fixed versions, and the first one above the installed version is chosen,
  so several release branches work.
- Asked again: no fix yet after a day, unknown after a week, fixed after a month. At most 300
  distribution records and 200 queries per run; the rest waits for the next run.
- Sent to OSV: CVE ids, package names, ecosystems, versions. Nothing about hosts.
- Wazuh's own fixed version wins. "No fixed version yet (per OSV)" shows in alerts, `/fleet`,
  `waldo fleet` and the dashboard.
- rpm-based and Windows hosts are not asked: OSV has no data in the form Wazuh reports them.

## ADR-071: A Discord bot alongside the webhooks

**Date:** 2026-12-16 · **Status:** accepted

**Context.** Discord got the same messages as Telegram but none of its interaction: no Done /
Snooze / Mute, no commands, no replies under the first message. A webhook cannot carry buttons
that work, and cannot receive anything.

**Decision.**
- A Discord channel may set `bot_token` and `channel_id` instead of `webhook_url`. Every sender
  (findings, digests, exploits, fleet, releases, reports, dashboard) then posts through
  `POST /channels/{id}/messages`. The bot posts under its own name and icon.
- With `actions_role_id`, findings in the security domain get the Done / Snooze / Mute buttons
  (the same actions as ADR-037), and the bot answers slash commands. Only members with that role
  may press or ask; everyone else gets a refusal that only they see.
- Button presses and commands arrive over the gateway: one outgoing WebSocket per bot token, kept
  by the service in a thread, with `intents: 0`. No public URL, no privileged intents, no message
  content. Heartbeats, resume and reconnect follow Discord's protocol; a missed heartbeat ACK
  reconnects; a wrong token or bad intents stop the thread with an error in the log. On battery
  (ADR-060) the connection is not kept.
- A button press is acknowledged at once (deferred update), then applied, then the message's row
  is replaced. Discord waits only 3 seconds, and a running cycle may hold the database longer.
- Command answers are ephemeral: only the asker, who has the role, sees them. So `/fleet` and
  card details with your versions are answered in any channel, unlike Telegram's private-topic
  rule.
- `waldo discord commands --apply` registers the commands for the bot's server (guild commands,
  visible at once). `waldo doctor` checks the token and that the bot can see its channel.
- Escalations and later PoCs are replies to the first message (`message_reference`, not failing
  when that message is gone).
- New dependency: `websockets` (the gateway; httpx has no WebSocket client).

## ADR-072: A multi-CVE advisory does not name the product of each CVE

**Date:** 2026-12-17 · **Status:** accepted

**Context.** CVE-2023-45648 (Apache Tomcat) came as CRITICAL for the watch item Apache HTTP Server,
"matched by name". The CVE record names Apache Tomcat, and the vendor gate passed because both
items share the vendor Apache Software Foundation. The text that matched was a CISA advisory for an
appliance that lists its third-party components, Apache HTTP Server among them, and dozens of CVEs.
Such an item says nothing about which component each CVE belongs to.

**Decision.** When a threat has structured records (a vendor or product, or any vulnerability
record), text matching reads only the title and description of its vulnerability records.
Advisory and news items still add references and signals. An advisory with no structured record
behind it is still matched by its text, since it is all there is. `MATCHER_VERSION` 4: every
threat is matched again silently, and matches the new rule no longer makes are dropped.

## ADR-073: ENISA EUVD and VulnCheck KEV as exploited signals

**Date:** 2026-12-17 · **Status:** accepted

**Context.** CISA KEV is the main "exploited" signal, and it is slow and US-centred. Two free
catalogues add to it: ENISA's EUVD, where EU CSIRTs (EU KEV) and CISA KEV mark records exploited,
and VulnCheck KEV, which holds CISA KEV plus many CVEs reported exploited elsewhere, each with its
public reports.

**Decision.**
- Source `euvd` (no key): reads the exploited set whole each run (`exploited=true`, 100 a page,
  `/api/search`, falling back to `/api/vulnerabilities`), every 12 h.
- Source `vulncheck_kev` (free community key in `auth.api_key`): pages
  `/v3/index/vulncheck-kev`, after the first run only what changed (`lastModStartDate`), every 6 h.
  Off in the example until the key is set. VulnCheck asks for attribution: the evidence line names
  "VulnCheck KEV".
- Both emit kind `intel` events per CVE with SSVC Exploitation `active`. They never create a threat
  and never count as CISA KEV (no KEV due date). VulnCheck's reports become references, its XDB
  entries exploit links.
- Fleet alerts name them in "Source:" with a link.

## ADR-074: A laid-out HTML email

**Date:** 2026-12-17 · **Status:** accepted

**Context.** The email was the Telegram text in a `pre-wrap` block: readable, but a wall of lines,
with a digest paragraph of 35 CVE ids for one product.

**Decision.** `notify/email_html.py` lays the same text out for mail clients, by the shape of each
line: a header with the level as a coloured badge and a coloured top border, rows of icon, label and
value in a table, the advisory text in a quiet box, links as buttons, a small signature with the
logo. Inline styles and tables only (Gmail, Outlook, Apple Mail). A folded product line in the mail
digest shows 12 CVE links, then "+N more" (`EMAIL_LINKS`). The plain-text part is unchanged.

## ADR-075: Patch Tuesday summary

**Date:** 2026-12-17 · **Status:** accepted

**Context.** Microsoft's monthly release arrives as dozens of single CVEs. A team plans the month's
patching from the overview: how many, which concern us, which are exploited.

**Decision.** `rules.patch_tuesday` (channels, hour): on the Wednesday after the second Tuesday, at
`hour` in the schedule's time zone, one message per channel: CVEs released on that Tuesday by the
MSRC feed, how many match the watchlist, the exploited ones, and per watch item its CVEs, the
highest score first, with the release notes link. Made up until Saturday when the service was off;
not sent while the feed has nothing for that day. Once a month (`meta: patch_tuesday.sent`).
`waldo patch-tuesday [--month] [--send]`.

## ADR-076: Example messages for screenshots

**Date:** 2026-12-17 · **Status:** accepted

**Decision.** `waldo demo` builds a finding, a digest, a fleet alert and a Patch Tuesday summary
from invented data (Acme products, CVE-2099 ids, example.com links, hosts web-01 …) and, with
`--send`, sends each to where that kind normally goes. The README screenshots come from it, so
they never show a real environment.

## ADR-077: Detection rules and an intel line per CVE

**Date:** 2026-12-18 · **Status:** accepted

**Context.** A finding said how to fix a flaw, not how to see it being used. And the evidence for
"exploited" and "weaponized" was spread over several sources and messages; ProjectDiscovery's
cvemap shows it in one line per CVE.

**Decision.**
- Source `sigma`: once a day the SigmaHQ repository tree (one GitHub API call). Rules under a folder
  or file named after a CVE become `scanner` references, not verified: they raise no exploit
  maturity. A finding shows up to two "Sigma rule" links next to the patch and record links.
- `/cve` (Telegram, Discord) adds an intel line: who says exploited (CISA KEV, ENISA EUVD,
  VulnCheck KEV, CIRCL), EPSS with its rank, ready-made exploits, PoCs, Sigma rules.
- The same seven places in both chats in the examples: critical, digest, releases, security
  releases, exploits, environment, leaks (`discord-cve` is `discord-critical`, new `discord-digest`,
  Telegram topic `leaks`).
- Email (ADR-074): the logo is centred and larger; lines are plain `div`s with a hanging icon, and a
  message that would pass 95 KB loses line styles, so Gmail (which clips at 102 KB) shows it whole.

## ADR-078: A database that does not grow without bound

**Date:** 2026-12-19 · **Status:** accepted

**Context.** Every event keeps the full JSON its source brought, so findings can be correlated
again after a change of rules (ADR-020). With EUVD, OSV and cvelist this is most of the file, and
it only grows. The audit log adds a row per cycle and per collected source, forever. Updates leave
free pages that SQLite does not give back.

**Decision.**
- Payloads are written zlib-compressed (`store.blob.pack`, level 6) into the same column; readers
  call `unpack`, which passes old text rows through. No migration rewrites the table in one go.
- `waldo db compact --yes` compresses the remaining text payloads in batches of 500 under the
  writer lock, then runs VACUUM. Without `--yes` it only reports. It is never run by the service:
  VACUUM rewrites the whole file and needs as much free disk.
- `rules.storage.audit_days` (default 180, 0 keeps everything): once a day the cycle deletes older
  audit rows, keeping the newest cycle rows that `waldo doctor` reads.
- `waldo db stats` shows the size, free pages, uncompressed payloads and the largest tables;
  `waldo doctor` warns when payloads are uncompressed or a quarter of the file (50 MB or more) is free.

**Not done.** Deleting old events: they are the history that rematching and replay use.

## ADR-079: Google Chat spaces

**Date:** 2026-12-19 · **Status:** accepted

**Context.** Teams on Google Workspace read Google Chat, not Telegram or Discord. A Chat app with
buttons needs a Google Cloud project and a public endpoint; an incoming webhook needs neither.

**Decision.**
- Channel type `google_chat` with `webhook_url` (a secret: the URL carries the key and token). It
  takes the Telegram payload, like email: tags become Chat markup (`*bold*`, `_italic_`, `~strike~`,
  `` `code` ``, `> quote`, `<url|text>`), link buttons become a line of links at the end. Feed text
  cannot open a link or a mention: a `<` it brings before a letter is replaced by `‹`.
- One message stays under 30,000 bytes (the API takes 32,000). A digest goes in the Telegram
  parts; with `threads` (default on) the later parts, escalations and exploit follow-ups reply in
  the thread of the first message (`messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD`).
- No buttons and no commands: a webhook cannot receive clicks. Done / Snooze / Mute stay in
  Telegram and Discord.
- `waldo doctor` checks only the shape of the URL: Chat has no read-only call for a webhook.
  `waldo test-notify` sends a sample.

## ADR-080: A bulletin for many CVEs does not make them aliases

**Date:** 2026-12-28 · **Status:** accepted

**Context.** An Ubuntu USN or a vendor advisory lists many CVEs; for the kernel, hundreds. The
correlator already links such an event to each CVE as its own threat (`targets_for`), but the threat's
aliases were the union of every identifier of every event, so each listed CVE carried all its siblings.
In a week the threats table grew from 60 MB to 790 MB, every rebuild of such a threat got slower, and
`waldo explain` showed unrelated CVEs as aliases.

**Decision.** An event with more than one CVE gives a threat only that threat's CVE (`own_ids`); an
event with one CVE still gives all its identifiers (GHSA, vendor ID, USN). Threats written before keep
their aliases until rebuilt: `waldo db compact --yes` rebuilds every threat whose aliases name more than three CVEs (a merge of single-CVE records
sharing a GHSA or vendor ID gives two or three)
(`repair_aliases`, 200 per transaction) before VACUUM; `waldo doctor` warns while any is left.

## ADR-081: A sent finding without a match is closed

**Date:** 2026-12-28 · **Status:** accepted

**Context.** When a match disappears on re-matching (an item removed from the watchlist, a wrong match
fixed such as the sibling aliases of ADR-080), scoring dropped the finding only while unsent. A sent one
stayed open for ever: in `waldo findings`, `/open`, the weekly report and the dashboard.

**Decision.** On scoring, a sent finding (`notified`, `updated`) whose watch item no longer matches the
threat is closed: state `acked`, `acked_by` = "waldo: no longer matches". It keeps its history and its
notifications; an unsent one is still deleted. Acked or muted findings are left as they are.
Re-matching runs after every watchlist edit; `waldo process --rematch` runs it on request.

## ADR-082: Docker for an existing setup, no registry image

**Date:** 2026-12-29 · **Status:** accepted

**Context.** The image built and passed a smoke test, but a real setup could not move into it: no ssh
for the Wazuh tunnel, no gitleaks or git for leaked secrets, compose fixed to `./config` and `./.env`,
and nothing said how to bring the database along or that two instances must not run at once.

**Decision.**
- The image installs `openssh-client`, `git` and `gitleaks` (pinned version, verified against the
  release's checksum file), and its user has a passwd entry and a home (a tmpfs under compose).
- Compose takes the config folder, env file and data from `WALDO_CONFIG`, `WALDO_ENV_FILE` and
  `WALDO_DATA`, with the old paths as defaults.
- SSH goes through an override file: a folder of its own with only the tunnel's Host block and its
  known_hosts, passed with `WALDO_SSH_CONFIG` (`ssh -F` does not check the file's owner, unlike
  `~/.ssh/config`), and the Mac's ssh agent from Docker Desktop, so no key enters the container.
- The database moves in and out through `waldo backup --now`; one Waldo runs at a time.
- No image is published to a registry; it is built from the repository (owner's decision).

