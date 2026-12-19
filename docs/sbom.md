# SBOMs: what is inside your applications

Wazuh sees OS packages. It does not see the jars inside `/opt/keycloak`, the node modules of an
n8n image or the wheels in a Python venv. An SBOM (software bill of materials) lists exactly that.
Waldo reads CycloneDX JSON made by [syft](https://github.com/anchore/syft) and:

- uses components that are watch items (Keycloak's `keycloak-services`, by purl) as installed
  versions, so findings get a version verdict (ADR-039);
- asks [OSV](https://osv.dev) which components have known vulnerabilities (package names and
  versions are sent, nothing else);
- sends an instant alert only when a component's vulnerability is attacked now, in CISA KEV or
  exploited; everything else is in `waldo sbom`, the weekly report and the dashboard;
- suggests watch items for vulnerable components no item covers (`waldo suggest`).

Design and limits: ADR-047 in [DECISIONS.md](DECISIONS.md).

## Three ways in

| Where the software is | How | Setup |
|---|---|---|
| A container image | `sbom.images` – Waldo runs syft on its own machine | `brew install syft` |
| A server folder (`/opt/keycloak`, `/opt/uptime-kuma`) | the server makes the SBOM daily, Waldo reads it with `sbom.ssh` | below, once per server |
| CI, or anything else | a file in the `sbom` folder next to the config, or `sbom.urls` | – |

After a change: `waldo config validate`, then `waldo sbom --refresh`.

## A server, with the script

`scripts/waldo-sbom-server.sh` does everything below in one go on a Linux server: installs a pinned
syft (checksum verified), a nightly cron job, and the read-only `waldo-sbom` user. Targets are
folders (`dir:/opt/keycloak`) or running Docker containers (`container:n8n`: the image the
container runs, read again every night, so upgrades are picked up by themselves).

On the Mac, once: `ssh-keygen -t ed25519 -N '' -C waldo-sbom -f ~/.ssh/waldo_sbom`. Then per server:

```sh
scp scripts/waldo-sbom-server.sh server:/tmp/
ssh -t server "sudo sh /tmp/waldo-sbom-server.sh '$(cat ~/.ssh/waldo_sbom.pub)' keycloak=dir:/opt/keycloak"
```

It prints the `~/.ssh/config` block and the `rules.yaml` lines to add. The manual steps follow,
for reading what the script does.

## A server folder, by hand

On the server, as root: install syft and make the SBOM every night.

```sh
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
install -d -m 0755 /var/lib/waldo-sbom
cat > /etc/cron.d/waldo-sbom <<'CRON'
17 3 * * * root /usr/local/bin/syft scan -q dir:/opt/keycloak -o cyclonedx-json=/var/lib/waldo-sbom/keycloak.json.tmp && mv /var/lib/waldo-sbom/keycloak.json.tmp /var/lib/waldo-sbom/keycloak.json
CRON
/usr/local/bin/syft scan -q dir:/opt/keycloak -o cyclonedx-json=/var/lib/waldo-sbom/keycloak.json
```

Read the install script before running it, or install syft from your distribution or the
release page. One line per folder; the file name is what Waldo will show.

A read-only account for Waldo, which can do nothing but print those files:

```sh
useradd --system --create-home --shell /bin/sh waldo-sbom
cat > /usr/local/bin/waldo-sbom-cat <<'SH'
#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
  "cat -- /var/lib/waldo-sbom/"*.json)
    f=${SSH_ORIGINAL_COMMAND#cat -- }
    case "$f" in *..*|*/*/*/*/*/*) exit 1 ;; esac
    exec cat -- "$f" ;;
  *) echo "only SBOM files" >&2; exit 1 ;;
esac
SH
chmod 0755 /usr/local/bin/waldo-sbom-cat
```

On the Mac: a key for this only, without a passphrase (the service runs unattended).

```sh
ssh-keygen -t ed25519 -N '' -C waldo-sbom -f ~/.ssh/waldo_sbom
cat ~/.ssh/waldo_sbom.pub
```

On the server, in `~waldo-sbom/.ssh/authorized_keys` (one line; `restrict` turns off forwarding,
a terminal and everything else):

```
restrict,command="/usr/local/bin/waldo-sbom-cat" ssh-ed25519 AAAA… waldo-sbom
```

On the Mac, in `~/.ssh/config`:

```
Host waldo-keycloak
  HostName keycloak.example.internal
  User waldo-sbom
  IdentityFile ~/.ssh/waldo_sbom
  IdentitiesOnly yes
```

Check it once by hand (this also accepts the host key): `ssh waldo-keycloak cat -- /var/lib/waldo-sbom/keycloak.json | head -c 200`.
Then in `rules.yaml`:

```yaml
sbom:
  ssh:
    - {name: keycloak, host: waldo-keycloak, path: /var/lib/waldo-sbom/keycloak.json}
  channels: [tg-security:critical]
```

## Reading it

```sh
waldo sbom                 # SBOMs, their age, the top 30 vulnerable components
waldo sbom --all
waldo sbom --refresh       # read now and ask OSV now
waldo doctor               # stale or failing SBOMs, syft missing
```

A stale SBOM is worse than none: it says a library is there after you removed it. `max_age`
(14 days) makes `waldo doctor` warn when the cron job stopped.
