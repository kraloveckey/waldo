#!/bin/sh
# Run before every push to a public remote (docs/PUBLISHING.md). Read-only: it changes nothing.
#   1. personal files (your config, .env, backups, keys) must not be tracked or about to be added;
#   2. gitleaks over the whole history and over the files about to be added;
#   3. your private words (~/.config/waldo/private-words.txt, one per line: company names, domains,
#      people) must not appear in anything that would be published.
set -u
cd "$(dirname "$0")/.." || exit 2
[ -d .git ] || { echo "not a git repository yet: see docs/PUBLISHING.md"; exit 2; }
problems=0

files=$( (git ls-files; git ls-files --others --exclude-standard) | sort -u)

echo "== personal files"
bad=$(printf '%s\n' "$files" | grep -E '^private/|(^|/)\.env$|^config/(channels|rules|sources|watchlist)\.yaml$|\.bak-|\.(pem|key|p12)$|(^|/)waldo\.db' || true)
if [ -n "$bad" ]; then
  printf 'would be published:\n%s\n' "$bad"; problems=1
else
  echo "ok"
fi

echo "== gitleaks"
if command -v gitleaks >/dev/null; then
  gitleaks git . --config .gitleaks.toml --redact --no-banner --log-level warn || problems=1
  gitleaks dir . --config .gitleaks.toml --redact --no-banner --log-level warn || problems=1
else
  echo "gitleaks is not installed (brew install gitleaks)"; problems=1
fi

echo "== private words"
words="${WALDO_PRIVATE_WORDS:-$HOME/.config/waldo/private-words.txt}"
if [ -f "$words" ]; then
  hits=$(printf '%s\n' "$files" | while read -r f; do [ -f "$f" ] && grep -I -n -i -F -f "$words" -- "$f" /dev/null; done | head -50)
  if [ -n "$hits" ]; then printf '%s\n' "$hits"; problems=1; else echo "ok"; fi
else
  echo "no word list at $words (one word per line): skipped"
fi

echo
if [ "$problems" -eq 0 ]; then echo "ready to publish"; else echo "NOT ready: fix the lines above"; fi
exit "$problems"
