# Reaching Wazuh through SSH

When the Wazuh indexer is reachable only through SSH, a tunnel started by hand dies with the
network, the VPN or a sleeping laptop, and the fleet view quietly gets old. Waldo opens the tunnel
itself (ADR-061): for each Wazuh run (once an hour) it starts
`ssh -N -L 127.0.0.1:9200:127.0.0.1:9200 <host>`, waits for the port, reads, and closes the tunnel.
No permanent process, nothing more to install, and nothing runs while Waldo is paused on battery
(ADR-060).

The `wazuh` source is *intermittent* (ADR-057): while the server is unreachable, Waldo
does not mark itself down, `waldo doctor` only warns ("last data 30 h ago"), and the weekly report,
the dashboard and `/status` say how old the fleet numbers are.

## Setup

In `~/.ssh/config` (replace host, user and key; `Port` only when it is not 22):

```
Host wazuh-tunnel
  HostName wazuh.example.internal
  Port 2222
  User you
  IdentityFile ~/.ssh/id_ed25519
  UseKeychain yes
  AddKeysToAgent yes
```

No `LocalForward` here: Waldo adds the forward itself, a second one would collide. The key must open
without a prompt (no passphrase, or a passphrase stored in the keychain: `ssh-add --apple-use-keychain
~/.ssh/id_ed25519` once). Check it: `ssh -o BatchMode=yes wazuh-tunnel true` must return without
asking anything.

In `sources.yaml`, the `wazuh` source:

```yaml
    urls: ["https://127.0.0.1:9200"]
    tunnel: { ssh_host: wazuh-tunnel }        # remote defaults to 127.0.0.1:<the same port>
```

The indexer certificate is issued for its own name, not 127.0.0.1: keep `ca_file` (Waldo checks the
chain against that CA only, ADR-035). `waldo doctor` opens the tunnel too and says
"ssh tunnel via wazuh-tunnel opens". If a tunnel already listens on the port (opened by hand), Waldo
uses it and leaves it alone.
