<p align="center"><img src="assets/logo.svg" alt="Waldo" width="280"></p>

<p align="center"><b>Self-hosted vulnerability and release watch for your stack.</b><br>
Only what concerns you, with what to do about it – in Telegram, Discord, Google Chat and email.</p>

---

Waldo reads the public sources a security team watches – CVE records, vendor advisories, CISA KEV,
EPSS, CERT notices, public exploits, honeypot activity, new releases and end-of-life dates – and
matches them against **your watchlist**. Instead of hundreds of CVEs a day you get the few that hit
products you run, each with its level, why it concerns you, which version fixes it and when to
patch.

## What it looks like

| Telegram | Discord |
|---|---|
| ![A finding in Telegram](assets/screenshots/telegram-finding.png) | ![A finding in Discord with buttons](assets/screenshots/discord-finding.png) |

| Email | Daily digest |
|---|---|
| ![A finding by email](assets/screenshots/email-finding.png) | ![The daily digest in Telegram](assets/screenshots/telegram-digest.png)<br>![The daily digest by email](assets/screenshots/email-digest.png) |

| Your hosts (Wazuh) | Patch Tuesday |
|---|---|
| ![An exploited CVE on your hosts](assets/screenshots/telegram-fleet.png) | ![The Patch Tuesday summary](assets/screenshots/telegram-patch-tuesday.png) |

| Commands in Telegram | Commands in Discord |
|---|---|
| ![The /menu in Telegram](assets/screenshots/telegram-menu.png) | ![The /menu in Discord](assets/screenshots/discord-menu.png) |

| Management dashboard | Terminal |
|---|---|
| ![The dashboard](assets/screenshots/dashboard.png) | ![waldo in the terminal](assets/screenshots/terminal.png) |

Every screenshot is made with `waldo demo` (`--dashboard` for the page): invented products and
CVE-2099 ids.

## What it does

**Watch**
- CVEs from cvelistV5, NVD, GHSA; vendor advisories and CERTs as RSS / Atom
- Exploitation signals: CISA KEV, ENISA EUVD, VulnCheck KEV, CIRCL sightings, honeypot attacks, EPSS
- Public PoCs (GitHub) and ready-made exploits (Metasploit, Exploit-DB, Nuclei templates)
- Detection: links to SigmaHQ rules for the CVE, next to the fix
- New releases (GitHub, Docker Hub, web pages), security releases and end of life

**Decide**
- Matching by CPE, purl and vendor-gated product names; one record per vulnerability across sources
- Deterministic rules in YAML: level, deadline, where it goes; no AI decides what matters
- Silence by design: one message per threat, a new one only on escalation; the rest in a daily digest

**Deliver**
- Telegram forum topics, Discord (bot with buttons, or webhooks), Google Chat spaces, email, Apprise
- Done / Snooze / Mute buttons and commands (`/status`, `/cve`, `/find`, `/fleet`, …) in both chats
- A weekly report, overdue reminders, a Patch Tuesday summary and a dashboard page for management

**Your environment** (optional)
- Wazuh, read-only: exploited CVEs on your hosts, with the fixed version from OSV
- Installed versions from Wazuh, SBOMs or simple probes; internet exposure checked passively
- Leaks: your keywords in public GitHub code, your GitLab history with gitleaks

## Quick start

```sh
git clone https://github.com/kraloveckey/waldo && cd waldo
uv sync
uv run waldo --config-dir ~/.config/waldo config init     # the example configuration to edit
cp .env.example ~/.config/waldo/.env && chmod 600 ~/.config/waldo/.env
alias waldo='uv run --project ~/src/waldo waldo --config-dir ~/.config/waldo --env-file ~/.config/waldo/.env'

waldo config validate        # file, line and field of every mistake
waldo collect                # the first run is history: stored, not sent
waldo findings               # what matched your watchlist
waldo test-notify            # a sample message to every channel
waldo service install --load # launchd on macOS, systemd on Linux
waldo doctor                 # is everything working
```

Docker and systemd: [deploy/README.md](deploy/README.md). Discord bot:
[docs/discord-bot.md](docs/discord-bot.md). Wazuh over SSH: [docs/wazuh-tunnel.md](docs/wazuh-tunnel.md).

## Configuration

Four YAML files, validated by schema (`waldo config validate`):

| File | What it says |
|---|---|
| `watchlist.yaml` | the products you run: names, vendors, CPEs, purls, versions, criticality |
| `sources.yaml` | where to read from, how often |
| `channels.yaml` | where to send: Telegram topics, Discord channels, email |
| `rules.yaml` | levels, deadlines, routes, digest, quiet hours, optional features |

Secrets only come from the env file (`${NAME}`), never from the YAML. Examples: [config/](config/).

## Useful commands

| Command | What it does |
|---|---|
| `waldo preview CVE-…` | the message Waldo would send for a CVE |
| `waldo explain CVE-…` | why it matched, and how the level was reached |
| `waldo replay run day.jsonl.gz` | a recorded day against your current config; nothing is sent |
| `waldo exploits` | the latest PoCs and why each was posted or not |
| `waldo fleet show` | exploited CVEs on your hosts |
| `waldo watch add …` | edit the watchlist from the terminal (`--apply` to write) |
| `waldo demo --send` | example messages for screenshots |

## Safety

- Feed content is untrusted: escaped per channel, mentions disabled, size-limited.
- Exploit code is never downloaded or run; PoCs are links, pinned to a commit.
- Exposure checks are passive; Wazuh is read-only; leaked secret values are never stored or sent.
- Facts about your environment go only to the channels you mark as private.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) – principles, data flow, data model
- [docs/DECISIONS.md](docs/DECISIONS.md) – every design decision with its reason
- [docs/ROADMAP.md](docs/ROADMAP.md) – what is done, what may come
- [docs/RESEARCH.md](docs/RESEARCH.md) – prior art and data sources

Data from VulnCheck KEV (VulnCheck), the OffSeq Mirage honeypot feed (CC BY 4.0, OffSeq
Cybersecurity), ENISA EUVD, CISA, FIRST EPSS, CIRCL and OSV is used under their terms.

## License

MIT, see [LICENSE](LICENSE).
