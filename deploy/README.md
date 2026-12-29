# Deploying Waldo

Supported targets, same code and config (ADR-009, ADR-032). Pick one.

| Target | How | Logs |
|---|---|---|
| macOS (launchd agent) | `waldo service install` | `~/Library/Logs/waldo/waldo.log`, rotated |
| Linux, your user (Kali, Ubuntu; systemd user unit) | `waldo service install` | `journalctl --user -u waldo` |
| Linux server, system-wide hardened unit | `deploy/systemd/waldo.service` (section 2) | `journalctl -u waldo` |
| Docker (Linux or Mac) | `docker compose up -d` (section 1) | `docker compose logs` |

| Target | Config | Data | Secrets |
|---|---|---|---|
| Docker (Linux or Mac) | `$WALDO_CONFIG` (`./config`) → `/config`, read-only | `$WALDO_DATA` (volume `waldo-data`) → `/data` | `$WALDO_ENV_FILE` (`.env`) |
| Linux native (systemd) | `/etc/waldo/` | `/var/lib/waldo/` | `/etc/waldo/waldo.env` |
| macOS native (launchd) | `~/Library/Application Support/waldo/` | same directory | `.../waldo/waldo.env` |

`waldo config paths` prints what a given invocation will use.

## Configuration files (all targets)

```sh
waldo --config-dir <config-dir> config init       # creates watchlist/sources/channels/rules.yaml
cp .env.example <secrets-file> && chmod 600 <secrets-file>
```

`config init` copies the bundled examples and never overwrites existing files (use `--force` to reset).
Edit, then validate: `waldo --config-dir <config-dir> --env-file <secrets-file> config validate`.
Use `--strict` to fail on warnings (for example, unset secrets of active channels).

## 0. `waldo service` – macOS and Linux without Docker or root

Run it with the same paths the service should use; the file is generated from them (the `waldo`
executable, `--config-dir`, `--data-dir`, `--env-file`), so nothing is edited by hand. From a
checkout (`uv run`) the service runs the checkout's `.venv/bin/waldo`.

```sh
cd ~/src/waldo
uv run waldo --config-dir config --env-file .env service show        # print the file, write nothing
uv run waldo --config-dir config --env-file .env service install     # write it, print the load commands
uv run waldo --config-dir config --env-file .env service install --load   # write and start
uv run waldo service status
uv run waldo service restart      # after updating Waldo or the config
uv run waldo service stop         # turn it off; stays off after a reboot
uv run waldo service start        # turn it on again
uv run waldo service uninstall --unload   # remove; the file is kept as .bak
```

- macOS: `~/Library/LaunchAgents/com.waldo.agent.plist`, starts at login, restarts after a crash,
  not after a clean stop. Logs: `tail -f ~/Library/Logs/waldo/waldo.log` (10 MB, five files kept).
  A sleeping Mac misses cycles; sources work from cursors, so the next cycle catches up.
- Linux: `~/.config/systemd/user/waldo.service`, validates the config before every start.
  `loginctl enable-linger $USER` keeps it running without a login session (servers, SSH).
- Do not run `waldo run` by hand while the service runs: the second one exits with code 3.

## 1. Docker

The image has Waldo, `ssh` (Wazuh tunnel), `git` and `gitleaks` (leaked secrets); not `syft`
(SBOMs: mount the SBOM files instead). It runs as UID 10001 with a read-only root filesystem, no
capabilities and `no-new-privileges`; only `/data`, `/tmp` and the home are writable (ADR-082).

**Run one Waldo at a time.** Two would send every message twice, and Telegram lets only one bot
poll. Stop the native service before `docker compose up`, and the container before going back.

### A new setup

```sh
cp .env.example .env && chmod 600 .env       # then fill in
docker compose build
docker compose run --rm --user "$(id -u):$(id -g)" -v "$PWD/config:/config" waldo config init
docker compose run --rm waldo config validate
docker compose up -d
docker compose logs -f
```

### Your existing config and database (e.g. moving from `waldo service` on a Mac)

The config folder and the env file stay where they are; compose reads them through three variables:

```sh
export WALDO_CONFIG="$HOME/.config/waldo" WALDO_ENV_FILE="$HOME/.config/waldo/.env"
docker compose build
docker compose run --rm waldo config validate
docker compose run --rm waldo doctor
```

`doctor` in the container checks the tokens, channels and the Wazuh tunnel without sending anything;
its service check does not apply there. To switch, bring the database along from a fresh backup:

```sh
waldo service stop
waldo backup --now
docker compose run --rm -v "$HOME/Library/Application Support/waldo/backups:/backups:ro" \
  --entrypoint sh waldo -c 'gunzip -c "$(ls -t /backups/*.db.gz | head -1)" > /data/waldo.db'
docker compose up -d
docker compose logs -f
```

Going back: `docker compose down`, copy the database out the same way (`/data/waldo.db` to the data
folder), `waldo service start`. Without the copy the native service starts from its older database
and sends again what the container already sent.

### SSH for the Wazuh tunnel

Your `~/.ssh` is not mounted: ssh rejects a `~/.ssh/config` owned by another user, and the container
need not see all your keys. Give it a folder of its own, e.g. `~/.config/waldo/ssh`, with:

- `config` – only the tunnel's Host block, plus `UserKnownHostsFile /ssh/known_hosts`; without
  macOS-only options such as `UseKeychain`;
- `known_hosts` – the lines for those hosts from your `~/.ssh/known_hosts`.

Then `cp deploy/docker-compose.override.example.yml docker-compose.override.yml` (git-ignored) and
`export WALDO_SSH="$HOME/.config/waldo/ssh"`. On a Mac the key stays in your ssh agent (Docker
Desktop passes it in; load it once with `ssh-add --apple-use-keychain ~/.ssh/<key>`). On a Linux
server use a deploy key readable by UID 10001, named in that config with `IdentityFile /ssh/<key>`.
`waldo doctor` in the container shows whether the tunnel opens.

## 2. Linux native (systemd)

```sh
# uv itself: https://docs.astral.sh/uv/getting-started/installation/ (pin the version from ADR-016)
sudo env UV_TOOL_DIR=/opt/waldo/tools \
         UV_TOOL_BIN_DIR=/usr/local/bin \
         UV_PYTHON_INSTALL_DIR=/opt/waldo/python \
         uv tool install /path/to/waldo          # or a git URL / built wheel
sudo install -d -m 0755 /etc/waldo
sudo waldo --config-dir /etc/waldo config init
sudo install -m 0600 .env.example /etc/waldo/waldo.env   # then fill in
sudo cp deploy/systemd/waldo.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now waldo
journalctl -u waldo -f
```

The unit uses `DynamicUser=yes`: a throw-away system user, `/var/lib/waldo` as the only writable
path, and a strict syscall / address-family sandbox. `ExecStartPre` validates the config, so a broken
config stops the start instead of running half-configured. Install the tool under `/opt` (not `/root`)
so the dynamic user can read it.

Upgrade: `sudo env UV_TOOL_DIR=... UV_TOOL_BIN_DIR=... UV_PYTHON_INSTALL_DIR=... uv tool install --reinstall /path/to/waldo && sudo systemctl restart waldo`.

## 3. macOS native (launchd)

```sh
uv tool install /path/to/waldo                    # installs ~/.local/bin/waldo
WALDO_DIR="$HOME/Library/Application Support/waldo"
mkdir -p "$WALDO_DIR" "$HOME/Library/Logs/waldo"
waldo config init                                 # default config dir on macOS is $WALDO_DIR
install -m 0600 .env.example "$WALDO_DIR/waldo.env"   # then fill in
waldo --env-file "$WALDO_DIR/waldo.env" config validate

sed "s|__HOME__|$HOME|g" deploy/launchd/com.waldo.agent.plist > ~/Library/LaunchAgents/com.waldo.agent.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.waldo.agent.plist
tail -f ~/Library/Logs/waldo/waldo.log
```

Stop: `launchctl bootout gui/$(id -u)/com.waldo.agent`.
A sleeping laptop simply misses cycles; collectors work from cursors, so the next cycle catches up.

## Wazuh fleet (optional)

Waldo can read what Wazuh found on your agents and tell you which of those CVEs are exploited
(ADR-034). Read-only; off until you switch it on.

1. In the Wazuh dashboard (Indexer management → Security), create a role with the index
   permission `read` on `wazuh-states-vulnerabilities-*` and `wazuh-states-inventory-system-*`
   only (the second is optional: it tells Waldo which kernel is running, so old installed kernels
   are left out, ADR-036) (cluster permission `indices:data/read/scroll/clear` is optional: without it scrolls just
   expire after two minutes), and a user mapped to that role only.
2. Copy the indexer's `root-ca.pem` next to the config, e.g. `/etc/waldo/wazuh-root-ca.pem`.
3. `.env`: `WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASSWORD`, `TG_TOPIC_ENVIRONMENT` (a new forum topic;
   `waldo telegram discover` shows its id), `DISCORD_WEBHOOK_WAZUH` (a webhook in #wazuh).
4. `sources.yaml`: the `wazuh` source with your indexer URL, `ca_file` and `active: true`.
   `rules.yaml`: uncomment `fleet:`. `channels.yaml`: the `wazuh` topic and `discord-environment`.
5. `waldo config validate`, then `waldo collect --source wazuh` and `waldo fleet show`.
   The first snapshot is history; alerts start from the next one.

Commands: `waldo fleet show [--all]`, `waldo fleet suggest` (watchlist YAML, prints only),
`waldo fleet digest [--weekly] [--send]`.

## Google Chat (optional)

In the space: its name → **Apps & integrations** → **Webhooks** → add one, copy the whole URL into
`GOOGLE_CHAT_WEBHOOK_URL` in the env file. In `channels.yaml` set `active: true` on `gchat-security`
and add `gchat-security` to the `channels` of the routes, `digest` or `weekly_report` you want there.
Then `waldo doctor` checks the URL and `waldo test-notify` sends a sample (ADR-079). Messages
carry links, not buttons; escalations and digest parts go into the thread of the first message.

## Buttons, reminders, weekly report

- **Buttons** (ADR-037): single findings in Telegram carry ✅ Done, 💤 Snooze 7d, 🔇 Mute 30d.
  The running service answers them within seconds. The bot must have no webhook. To let only
  yourself press them, set `actions_from: [<your Telegram user id>]` on the channel. The same from
  the command line: `waldo finding done|snooze|undo <#>`, `waldo mute <item> [--days N] [--remove]`.
- **Overdue** (ADR-038): `waldo overdue`, `waldo overdue --fleet`.
- **Weekly report**: set `weekly_report.channels` in `rules.yaml`. `waldo report` shows it,
  `waldo report --send` sends it now; otherwise it goes out on `schedule.weekly`.
- **Suggestions**: `waldo suggest` prints watchlist YAML; `waldo suggest --dismiss <key>`.
- **Your versions** (ADR-039): from the Wazuh package inventory (role: read on
  `wazuh-states-inventory-packages-*`). `waldo fleet versions` shows what belongs to which item;
  add exact names with `match.packages` where it guessed wrong or nothing.
- **Not a package** (/opt/jenkins, a container): `deployed.probe` in the watchlist asks the
  service its version over HTTP (ADR-042); `waldo fleet probe` tries them now.
- **Email** (ADR-043): set `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS` (and port / `tls` in
  `channels.yaml`), then `waldo doctor` (logs in, sends nothing) and `waldo test-notify`.
- **Exposure** (ADR-044): `rules.yaml → exposure.domains`; `waldo exposure --refresh` the first
  time (crt.sh can take a minute for a big domain), `waldo exposure` afterwards.
- **Doctor** (ADR-040): `waldo doctor`, `waldo doctor --offline`.
- **Backups** (ADR-041): daily, in `<data dir>/backups`. `waldo backup`, `waldo backup --now`.
  Restore: stop the service, remove `waldo.db-wal` and `waldo.db-shm`,
  `gunzip -c backups/waldo-<date>.db.gz > waldo.db`, start the service.
- **Database size** (ADR-078): `waldo db stats`; `waldo db compact --yes` once after upgrading from
  a version without compressed payloads, and when `waldo doctor` suggests it.

## Heartbeat

Create a **Push** monitor in Uptime Kuma, put its URL into `UPTIME_KUMA_PUSH_URL`, and set the monitor's
heartbeat interval a little above `heartbeat.interval` in `channels.yaml` (default 5 minutes).
Waldo pushes `status=up` after every successful cycle, and `status=down` when a cycle fails or
when an active source has had no successful run for `heartbeat.source_stale_after` (default 6 h;
the message names the sources). If Waldo stops altogether, the pushes stop and Kuma raises the
alarm after its own interval. In Kuma, set "Retries" to 1–2 so one bad cycle does not page you.

## Exit codes

`0` ok · `1` invalid config or runtime error · `2` command not implemented yet · `3` another instance is running.
