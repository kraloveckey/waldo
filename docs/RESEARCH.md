# Waldo – research: prior art, data sources, borrowed ideas

Date: 2026-11-20.

## 1. Prior art

| Project | What it does | What we take | Why not just use it |
|---|---|---|---|
| **OpenCVE** (self-hosted BSL, also cloud) | Syncs CVEs, vendor/product subscriptions from CPE, filters by CVSS/EPSS/KEV, automations, email/webhook | Subscription model, CVE change history, condition-based automations | CVE only (no vendor bulletins, CERTs, releases); heavy stack; no native Telegram/Discord |
| **CIRCL Vulnerability-Lookup** (AGPL, public instance vulnerability.circl.lu) | Correlates vulnerabilities across many sources (CVE, GHSA, vendor CSAF), sightings (exploited / seen), API + RSS | **As a data source**: API, sightings as an exploitation signal, CSAF coverage | A platform, not alerting for our stack |
| **CVE Watcher**, **cve-alert**, **BotPEASS** / **Bot-CVE-Notif** | Scripts: cvelistV5 or NVD → keyword/vendor filter → Discord/Slack/Telegram | cvelistV5 as a source, version matching | No scoring, KEV/EPSS, cross-source dedup or quality templates |
| **SECMON** | Web tool: CVE + RSS, daily report, email | CVE and RSS in one report | Outdated, no chat channels |
| **NewReleases.io** (SaaS) | Releases from GitHub, GitLab, PyPI, npm, Docker Hub and more; hourly/daily/instant; chat and webhook | Project → provider model, delivery frequency, release notes in the message | SaaS, no CVE context |
| **Argus** (release-argus, Go, Apache-2.0) | Self-hosted release monitor: GitHub owner/repo or URL + regex; webhooks; UI | URL + regex for sites without an API, deployed vs latest version | Releases only |
| **Diun** | New Docker image versions | Container stack | Docker only |
| **endoflife.date** (API v1) | EOL and support cycles for 300+ products | EOL warnings | Data source, not a system |
| **Apprise** | One library → 100+ notification services | Fallback channel | Loses rich formatting |

**Conclusion:** no self-hosted tool combines (a) vendor bulletins + CVE + KEV/EPSS + exploit intel,
(b) releases/EOL, (c) a watchlist of our stack with versions, (d) quality Telegram/Discord/Email delivery.

## 2. Data sources

**Core vulnerability data (tier A, structured):**
- cvelistV5 – official CVE list in CVE JSON 5, daily baseline + hourly delta releases, includes CISA ADP (KEV, SSVC, CVSS/CWE/CPE "Vulnrichment"); `cves/deltaLog.json` holds 30 days of changes, newest first (used by Waldo, ADR-019)
- NVD API 2.0 – with an API key 50 requests / 30 s (without 5 / 30 s); `lastModStartDate/EndDate` for increments, window ≤ 120 days
- GitHub Advisory Database (GHSA) and OSV.dev – packages and distro ecosystems, cross-ID aliases
- CISA KEV JSON – exploitation fact
- FIRST EPSS API – exploitation probability

**Vendors (tier A, RSS / CSAF / API):** MSRC, Fortinet PSIRT, Atlassian (RSS from jira.atlassian.com
issue search), GitLab security releases, Ubuntu USN, Debian DSA, Red Hat CSAF, Cisco, Palo Alto,
Chrome Releases, Apple, Oracle CPU, AWS bulletins.

**CERTs / government:** CERT-UA, CISA advisories, CCCS, CERT-FR, HKCERT, ENISA (HTML listing).

**Exploit and research intelligence (phase 4):**
- CVE record references with tags (`exploit`, `patch`, `vendor-advisory`, `mitigation`, `technical-description`)
- nomi-sec/PoC-in-GitHub – auto-collected GitHub PoCs indexed per CVE (`<year>/CVE-*.json`); the project itself warns that PoCs can be malware
- Exploit-DB (file index), Metasploit module metadata, ProjectDiscovery nuclei-templates (CVE templates)
- CIRCL Vulnerability-Lookup sightings
- Research blogs (tier B): watchTowr Labs, Rapid7, Horizon3, Assetnote, ZDI, Talos, Unit 42, Google TI

**News (tier B – context and "exploited" signal only):** BleepingComputer, The Hacker News, SecurityWeek.

**Releases:** GitHub Releases API, Docker Hub, endoflife.date, vendor pages (regex).

## 3. Ideas borrowed from reference projects

Both projects belong to other people and live independently; we only take ideas and source URLs.

**From SecPulse:** deterministic scoring; KEV lookup for every CVE; EPSS; grouping by CVE and one
batched card for browser CVEs; "hot" classes (RCE / auth bypass → HIGH) and "dependency inside the
product → LOW"; check-feeds / seed / dry-run / mock modes; "sources used" table as monitoring evidence;
candidate URLs per feed; HTML source for sites without RSS; Atlassian advisories via public issue-tracker RSS;
remediation SLA hints from policy.

**What we do differently:** YAML config with a schema instead of in-file globals; structured matching
(CPE/purl/version) instead of text regex only; NVD with a key; `defusedxml` instead of `xml.etree`;
SQLite instead of a spreadsheet as working storage; pluggable channels; release and EOL tracking;
modular package with tests.

**From an LLM-based digest we looked at:** watchlist format (Product + comma-separated Aliases + Active
yes/no), tier A/B sources, archive for dedup, 🚨 marker and stack matches floated to the top, date and direct
link per item, the long list of CERT and vendor source URLs.
**Not taken:** the LLM as data collector – no guarantee of completeness or link correctness, decisions not reproducible.

## 5. Lessons from a spreadsheet-backed digest

**Source candidates not yet in `sources.example.yaml`** (each needs a feed check before adding):
Palo Alto PSIRT (security.paloaltonetworks.com), Cisco PSIRT, Debian security tracker, Red Hat security
updates, Zero Day Initiative published advisories, CERT-EU advisories, CERT-FR avis, CERT/CC VU notes,
HKCERT bulletins, Canadian Cyber Centre alerts, VulnCheck advisories, Apple security releases
(support.apple.com/en-us/100100), Oracle security alerts, Adobe security bulletins, Cisco Talos
vulnerability reports, IBM X-Force Exchange, Chrome Releases blog.

**Watchlist ideas:** Google Workspace, Chrome / Chromium / V8, Microsoft 365 / Entra ID / Windows Server,
cloud (GCP, AWS, Azure), Palo Alto PAN-OS, Cisco IOS XE / ASA / FTD, Apple macOS / iOS, Adobe Acrobat /
ColdFusion, Oracle Java. Add only what you actually run.

**AI news sources** (vendor and research blogs): out of Waldo's scope today (security + releases).

**Failure modes Waldo must not repeat:**
- The same CVEs sent again in consecutive runs: dedup by a free-text archive does not hold.
  → Waldo dedups by identifier in the database (ADR-008, correlator).
- Links stored double-wrapped in redirect URLs, so the same link never compares equal and readers get
  redirects instead of direct links. → Waldo normalizes URLs, keeps only source-field links, never wraps them.
- Landing pages (a catalog home, a release-notes index) sent despite a "direct links only" rule.
  → Waldo links to the specific record (advisory, CVE record, KEV search for the CVE).

## 6. Second look at similar tools (2026-11-26)

Checked again before redesigning messages and adding the exploit feed. What is worth taking:

| Tool | Idea | Waldo |
|---|---|---|
| OpenCVE (projects, notification filters, automations, daily AI report) | Per-channel filters ("high severity → watched channel, rest → quiet one"); triage tags and statuses on a CVE; scheduled reports | Routes already do the first. Triage (`/ack`, `/mute`, statuses) – phase 5. Daily / weekly report – phase 3 |
| Apify "CVE & Advisory Monitor", cve-watcher | First run records a baseline instead of alerting on history, but still sends **one baseline summary** so the start is not silent | Seed exists (ADR-023, ADR-026). Add: one "Waldo started: N products, M historical findings recorded, top 5" message after the first seed |
| Diun, What's Up Docker | Watch running containers through the Docker socket; notify on new tags **and digest changes** (security rebuilds of the same tag) | Phase 2: `dockerhub` releases with digest tracking; optional discovery of images from `docker ps` |
| CIRCL Vulnerability-Lookup | Sightings: seen / exploited / patched, collected from the Fediverse, MISP, Exploit-DB, Shadowserver | Phase 4 source: "being discussed" and "seen exploited" signals, no account needed for reading |
| BotPEASS / Bot-CVE-Notif / SECMON | Keyword match → chat; daily CVE report with CVSS changes and newly exploitable CVEs | Nothing new; Waldo already scores, deduplicates and explains |
| CVE-Radar, Shield | Dashboard with trends; cross-host dependency watcher | Small web UI is phase 5; SBOM / lockfile import (OSV by purl) is phase 6 |
| n8n + LLM digests (CVE Stack Monitor and similar) | Executive paragraph on top of a ranked list | Only as optional summary text (principle 1: an LLM never filters or scores) |

Message design was checked against what these tools send: most post one long paragraph or a plain
field dump. Waldo's layout (ADR-027) puts the decision first: level and product, one score line, one
"why now" signal, then affected / fixed / deadline, and only then the description, collapsed.
