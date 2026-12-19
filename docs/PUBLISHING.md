# Publishing Waldo, and keeping your own setup out of it

The repository is public under the MIT license. Your own configuration, secrets, database and
backups never live inside it: they sit in `~/.config/waldo` (configuration and `.env`) and in the
data folder (`~/Library/Application Support/waldo` on macOS). The `.gitignore`, a gitleaks
pre-commit hook, a gitleaks job in CI and `scripts/publish-check.sh` are four layers that keep it so.

## Once: move your configuration out of the working tree

Run from anywhere; nothing is deleted, files are moved.

```sh
waldo service status
mkdir -p ~/.config/waldo && chmod 700 ~/.config/waldo
cd ~/src/waldo
mv .env ~/.config/waldo/.env
mv config/channels.yaml config/rules.yaml config/sources.yaml config/watchlist.yaml ~/.config/waldo/
mv config/*.bak-* config/watchlist.old.yaml config/*.pem ~/.config/waldo/ 2>/dev/null
ls ~/.config/waldo
```

Paths written inside your files must follow, e.g. `ca_file:` in `sources.yaml`:

```sh
grep -n "src/waldo/config" ~/.config/waldo/*.yaml
```

and change each one to `~/.config/waldo/...` (an absolute path: `/Users/<you>/.config/waldo/...`).

Point the alias at the new place (in `~/.zshrc`), then reinstall the service so launchd uses it:

```sh
alias waldo='uv run --project ~/src/waldo waldo --config-dir ~/.config/waldo --env-file ~/.config/waldo/.env'
waldo config validate
waldo service install --load
waldo doctor
```

Optional: a list of words that must never appear in the public code (company names, domains,
people), one per line, for `publish-check.sh`:

```sh
printf '%s\n' mycompany mycompany.com > ~/.config/waldo/private-words.txt
```

## Once: the repository

```sh
cd ~/src/waldo
git init -b main
uv run pre-commit install
git add -n .
sh scripts/publish-check.sh
git add . && git commit -m "Waldo: initial public release"
git remote add origin git@github.com:<you>/waldo.git
git push -u origin main
```

`git add -n .` lists what would be committed without committing: read it once.

With Discord webhooks (not the bot), point their avatar at the published picture
(`assets/avatar.png`, 512×512, with its background): set `avatar_url` on those channels to
`https://raw.githubusercontent.com/<you>/waldo/main/assets/avatar.png`. The bot takes its icon from
the Developer Portal and needs nothing here.

## Every time before a push

```sh
sh scripts/publish-check.sh && git push
```

It fails when a personal file is tracked or about to be, when gitleaks finds a secret in the
history or the working tree, or when one of your private words appears in a file that would be
published.

## If something slipped through

A pushed secret is public from that second: rotate it first (new token, new password), then clean
the history (`git filter-repo`) and force-push. Cleaning without rotating does not help.
