# Changelog

Waldo follows [semantic versioning](https://semver.org). Decisions behind each change: docs/DECISIONS.md.

## Unreleased

- Docker for a real setup (ADR-082): the image has `ssh`, `git` and `gitleaks` (checked against the
  release checksums) and a home for its user; compose reads your config, env file and data from
  `WALDO_CONFIG`, `WALDO_ENV_FILE`, `WALDO_DATA`; `deploy/docker-compose.override.example.yml` adds
  SSH for the Wazuh tunnel (`WALDO_SSH_CONFIG`, the Mac's ssh agent); deploy/README.md section 1
  covers moving a database in and out and running one Waldo at a time.
  In the container `waldo doctor` reports the service as run by compose (`WALDO_CONTAINER`), and the
  home tmpfs belongs to the waldo user.
- Fix: a bulletin for many CVEs (an Ubuntu USN, a vendor advisory) gave every CVE it lists all the
  others as aliases; the threats table grew with the square of the list (ADR-080).
  `waldo db compact --yes` repairs a database written before; `waldo doctor` and `waldo db stats`
  count the threats still to repair: those naming more than three CVEs.
- A sent finding whose match disappeared (a wrong match fixed, an item removed from the watchlist)
  is closed (`acked`, by "waldo: no longer matches"), so it leaves the open lists (ADR-081).
  `waldo process --rematch` matches every threat again without a watchlist edit.
- `waldo doctor` shows a late cycle in minutes: "last cycle 0 h ago" in red hid a 20-minute delay.

## 0.1.0 – 2026-12-19

First public release.

- Security watch: CISA KEV, CVE records (cvelistV5), NVD, GitHub advisories, OSV, EPSS, ENISA EUVD,
  VulnCheck KEV, CIRCL sightings, vendor / CERT / news feeds (RSS, Atom); PoCs (PoC-in-GitHub, GitHub
  search), ready-made exploits (Metasploit, Exploit-DB, Nuclei) and links to Sigma detection rules.
- Matching against a watchlist (CPE, purl, vendor and product text), deterministic levels from
  `rules.yaml`, version verdicts from your installed versions.
- Delivery: Telegram (forum topics, buttons, commands), Discord (bot with buttons and commands, or
  webhooks), Google Chat, email as an HTML card; instant messages, digests, weekly report, Patch Tuesday
  summary, management dashboard.
- Release watch: GitHub, Docker Hub, web pages; security releases; end of life from endoflife.date.
- Your environment, optional and private (ADR-055): Wazuh fleet view (read-only) with fixed versions
  from OSV, version probes, SBOMs, passive internet exposure, leaked secrets on GitHub and GitLab.
- Operations: `waldo doctor`, `waldo replay`, `waldo db stats | compact`, daily backups, launchd /
  systemd service, Docker image tested in CI.

### Changes during development


- Metasploit, Exploit-DB and Nuclei sources: a ready-made exploit or detection template makes a
  threat "weaponized", so the matching rule and the fleet signal fire (ADR-058).
- `waldo doctor`, `service restart` and `service status` notice a service file that still uses old
  paths, e.g. after moving the config folder (ADR-059), and a service that keeps exiting at start.
- `power.pause_on_battery`: a laptop runs no cycles and no bot polling on battery (ADR-060).
- Wazuh through SSH: `tunnel: { ssh_host }` opens the tunnel only for each run (ADR-061).
- `waldo service stop` / `waldo service start`: off and on, off survives a reboot (ADR-061).
- Digests link the PoC or ready-made exploit behind "Public PoC" / "Public exploit" (ADR-062).
- Emails carry the Waldo logo, attached inline (`logo: false` on the email channel turns it off).
- "Public PoC (per CISA, no link yet)" when only CISA's assessment says a PoC exists; collapsed links
  read "github.com (+2 more)".
- Telegram: `/menu` with buttons, `/cve`, `/find`, `/fleet`, `/exploits`; `waldo telegram commands --apply`
  registers them for the "/" list (ADR-063).
- Tests: fuzzing of every feed parser, failure injection for whole cycles, a smoke test of every CLI
  command, pip-audit in CI (ADR-064). Fixed five parser crashes the fuzzing found.
- filelock >= 4.3 (known vulnerabilities in 4.2.x).
- Exploit feed: later PoCs of a posted CVE arrive as a reply under the post, at most `followups` (5)
  per CVE (ADR-065).
- `waldo` without a command shows the logo and the command list.
- CIRCL sightings count only from trusted reporters (Shadowserver honeypots, CIRCL's KEV catalogue,
  PoCs on GitHub/GitLab); a new source's history no longer sets off fleet alerts;
  `waldo source reset`; fleet alerts are easier to read and go out grouped per cycle (ADR-069).
- OSV source: the fixed version (or "no fix yet") for fleet detections Wazuh gave none for, kernels
  and PyPI/npm packages included (ADR-070).
- Discord bot: Done / Snooze / Mute buttons, slash commands for one role (ephemeral answers),
  replies under the first message; `waldo discord commands --apply`; docs/discord-bot.md (ADR-071).
- A CVE is no longer matched to a product through the text of an advisory that lists many CVEs and
  components (ADR-072). The email logo is a small signature at the end. Example config: the
  Discord bot, the `environment` topic and channel. Principles moved to docs/ARCHITECTURE.md.
- New sources: ENISA EUVD and VulnCheck KEV mark CVEs exploited (ADR-073). Removed
  `tools/wazuh_inventory.py` (`waldo fleet suggest` does it) and unused code.
- The email is a laid-out HTML card; the mail digest shows 12 CVE links per product (ADR-074).
  Patch Tuesday summary (ADR-075). `waldo demo` for screenshots (ADR-076). README rewritten.
- Sigma rule links in findings, an intel line in `/cve`, the same seven places in both chats in the
  examples, email size kept under Gmail's clipping limit (ADR-077).
- `waldo config validate` checks the channels of every rules section (a typo in `weekly_report`
  went unnoticed); `waldo doctor` warns about an active channel that cannot send.
- Google Chat spaces as a channel through an incoming webhook: the same text as Telegram in Chat
  markup, links at the end, escalations and digest parts in one thread (ADR-079).
- The dashboard page can also go by email, as an attachment (`dashboard.channels`).
- Exposure: "recently seen" counts from the run's time, not the wall clock; tests no longer depend
  on today's date (the suite passes with the clock moved years ahead).
- Docker image on Python 3.13; `.dockerignore` keeps local files out of the image.
- Database growth (ADR-078): event payloads stored compressed (about a tenth of the size), the
  audit log kept for `storage.audit_days` (180), `waldo db stats` and `waldo db compact --yes` for an
  existing database; `waldo doctor` says when compacting is worth it.
- `waldo replay export | run`: record a day of events, replay it with any config without sending;
  a regression test replays recorded days (ADR-066).
- Digests: a big product (236 Chrome CVEs) is one paragraph in mail and is named again when it goes on
  in chat; no blank gaps in the digest mail.
- Fixed: `doctor` on an unexpected GitHub answer; a missing Wazuh `ca_file` is now a clear error.
- Releases: a release whose notes are silent but which an advisory names as the fix of an open
  finding is a security release; routes take `types` (security apart); LOW releases are silent in
  Telegram; `waldo doctor` shows failing and late release checks (ADR-067).
- CIRCL Vulnerability-Lookup sightings: "seen exploited" and "public PoC" from honeypots, MISP and
  others; any source saying "actively exploited" now counts (ADR-068).
- `digest.links_per_group` shortens big products in chat only; the mail lists every CVE.
- Tests: the CLI end to end (a day, the service lifecycle, the fleet) and every doctor check;
  431 tests, 87% coverage.
