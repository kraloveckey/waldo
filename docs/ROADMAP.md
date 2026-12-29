# Waldo – roadmap

Markers: `[ ]` not started · `[~]` in progress · `[x]` done. Each item names the decisions behind it
(`docs/DECISIONS.md`). Last update: 2026-12-19.

## Foundations – done
- [x] uv, ruff, mypy --strict, pytest; config schemas with `waldo config validate` (file, line, field)
- [x] Per-OS paths, SQLite (WAL) with numbered migrations, CLI, packaging: launchd, systemd, Docker

## Security watch – in use
- [x] CISA KEV, cvelistV5, NVD, GHSA, EPSS, CISA vulnrichment (ADR-017 – ADR-029)
- [x] RSS / Atom: vendor advisories, CERTs, news; news adds references and the exploited signal only (ADR-051)
- [x] PoCs: PoC-in-GitHub, GitHub search; later PoCs as replies under the first post (ADR-056, ADR-065)
- [x] Ready-made exploits: Metasploit, Exploit-DB, Nuclei (ADR-058)
- [x] CIRCL sightings from trusted reporters only (ADR-068, ADR-069)
- [x] ENISA EUVD and VulnCheck KEV as exploited signals; Sigma rule links; intel line in `/cve`
      (ADR-073, ADR-077)
- [x] Patch Tuesday summary of the month for your products (ADR-075)
- [x] Correlation by identifier, matching by CPE / purl / vendor-gated text, rules, seed and rematch
      without noise (ADR-020 – ADR-026, ADR-072)
- [x] Telegram (forum topics), Discord (bot or webhooks), Google Chat (ADR-079), email, Apprise; outbox with routes, quiet
      hours, escalation as a reply; daily digest (ADR-024, ADR-043, ADR-071)

## Release watch – done
- [x] GitHub releases, Docker Hub, web pages; end of life (ADR-045, ADR-049)
- [x] Security releases recognised from advisories, routed on their own (ADR-067)

## Reports – done
- [x] Weekly report, overdue reminders, watchlist suggestions (ADR-038)
- [x] Management dashboard as one HTML file (ADR-048)
- [x] `waldo doctor`, backups, heartbeat to Uptime Kuma (ADR-040, ADR-059)
- [x] HTML email card that Gmail shows whole (ADR-074); `waldo demo` for screenshots (ADR-076)
- [x] Compressed payloads, audit log retention, `waldo db stats | compact` (ADR-078)

## Your environment – done
- [x] Wazuh fleet, read-only and optional, over an SSH tunnel opened per run (ADR-034 – ADR-036, ADR-061)
- [x] Fleet alerts: exploited CVEs on your hosts, grouped per cycle, with evidence (ADR-069)
- [x] OSV: fixed versions for detections Wazuh gives none for (ADR-070)
- [x] Installed versions from Wazuh, probes or by hand (ADR-039, ADR-042)
- [x] Internet exposure (passive), attacked-now signals (ADR-044, ADR-046)
- [x] Environment details only in private channels (ADR-055)
- [x] Leaks: GitHub code search; GitLab and your sites optional (ADR-053)
- [x] SBOM input, optional (ADR-047)

## Interaction – done
- [x] Buttons Done / Snooze / Mute and commands in Telegram and Discord (ADR-037, ADR-063, ADR-071)
- [x] `waldo watch …` to edit the watchlist (ADR-052); service control, pause on battery (ADR-060, ADR-061)
- [x] `waldo replay`: test a config against a recorded day, nothing sent (ADR-066)

## Quality
- [x] Fixture tests for every source, fuzzing of every parser, failure injection, CLI end to end,
      recorded real days (ADR-064, ADR-066); pip-audit and gitleaks in CI

## Next
- [x] A week of daily use: noise counted with `waldo replay run`; fixes ADR-080, ADR-081
- [x] Docker: run your existing config and database in a container, Wazuh tunnel and gitleaks
      included, built and smoke-tested in CI on every push (ADR-082). No registry image: build it
      from the repository.

## Ideas, not planned yet
- More chat targets: Slack, Matrix (Apprise covers some today)
- A web view of findings, read-only
