"""Leaked secrets and internal names (ADR-053).

Three places, each optional:

* **GitHub** – public code search for your keywords (domains, internal names). Every file that
  matches is read once and checked with the rules below: a file that names you *and* holds a
  password, a token or a private key is a ``secret``; a file that only names you is a ``mention``.
  Code search sees the default branch of indexed repositories only, not their history; it allows
  about 10 searches a minute, so it runs every ``every`` (6 h).
* **GitLab** – your own server: every project the read-only token sees, the whole history, with
  gitleaks (``brew install gitleaks``). A project is scanned again only after new activity; each
  cycle spends at most ``budget_minutes`` and goes on next time, so the first pass over a big
  server takes a few days.
* **Web** (off by default) – one GET per own host name (from ``exposure``) for ``/.git/HEAD`` and
  ``/.env``: a site that serves its repository or its environment file.

What is never done: a found secret is never stored, logged, sent or tried. Only where it is, the
rule that fired and a masked preview (the first characters) are kept. Results go only to
``leaks.channels`` – which you keep private – and to ``waldo leaks``. The first run of each place
is a baseline: one summary message, the details in ``waldo leaks``.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from waldo.config.loader import ConfigBundle
from waldo.config.schema import LeaksGitlab, LeaksRules
from waldo.logs import get_logger

log = get_logger(__name__)

LAST_KEY = "leaks.last"
MAX_FILE = 1024 * 1024
SEARCH_PAGES = 10  # GitHub returns at most 1000 results per query
SEARCH_PAUSE = 7.0  # seconds between code searches: 10 a minute with a token

# ---------------------------------------------------------------- secret rules

RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("gitlab-token", re.compile(r"\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("slack-webhook", re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}")),
    ("discord-webhook", re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{30,}")),
    ("telegram-bot-token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("google-oauth-secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    (
        "url-credentials",
        re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://([^\s:/@'\"]{1,64}):([^\s@/'\"]{3,128})@[\w.-]+"),
    ),
    (
        "password-assignment",
        re.compile(
            r"(?i)\b(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret"
            r"|private[_-]?key)\b[\"']?\s*[:=]>?\s*[\"']([^\s\"']{6,128})[\"']"
        ),
    ),
]
PLACEHOLDER = re.compile(
    r"^(?:\$\{?|<|%|\{\{|\*{3,}|x{4,}|changeme|change_me|example|sample|dummy|test|password|secret|your[_-]"
    r"|null|none|true|false|os\.environ|process\.env|env\(|getenv)",
    re.IGNORECASE,
)


@dataclass
class SecretHit:
    rule: str
    line: int
    preview: str  # the first characters, then the length: never the value


def mask(value: str) -> str:
    return f"{value[:3]}… ({len(value)} chars)" if len(value) > 3 else "…"


def find_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            line = line[:2000]
        for rule, rx in RULES:
            for m in rx.finditer(line):
                value = m.group(m.lastindex or 0)
                if rule in ("password-assignment", "url-credentials") and PLACEHOLDER.match(value):
                    continue
                hits.append(SecretHit(rule, n, mask(value)))
    return hits


# ---------------------------------------------------------------- storage


@dataclass
class Hit:
    provider: str
    target: str
    kind: str
    path: str = ""
    ref: str = ""
    url: str | None = None
    rules: list[str] = field(default_factory=list)
    detail: str = ""
    keyword: str | None = None
    author: str | None = None

    def fingerprint(self) -> str:
        # the same leak in a newer version of the same file stays one row
        place = f"{self.provider}|{self.target}|{self.path}|{','.join(sorted(set(self.rules)))}|{self.kind}"
        if self.provider == "gitlab":
            place += f"|{self.ref}"
        return hashlib.sha256(place.encode()).hexdigest()[:32]


def store(conn: sqlite3.Connection, hits: list[Hit], now: datetime, baseline: bool) -> int:
    """Insert new hits, refresh known ones; returns how many are new."""
    new = 0
    stamp = now.isoformat()
    for h in hits:
        known = conn.execute("SELECT 1 FROM leak_hits WHERE fingerprint = ?", (h.fingerprint(),)).fetchone()
        new += known is None
        conn.execute(
            "INSERT INTO leak_hits (fingerprint, provider, target, path, ref, url, kind, rules, detail,"
            " keyword,"
            " author, first_seen, last_seen, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(fingerprint) DO UPDATE SET last_seen = excluded.last_seen, ref = excluded.ref,"
            " url = excluded.url, detail = excluded.detail",
            (
                h.fingerprint(),
                h.provider,
                h.target,
                h.path,
                h.ref,
                h.url,
                h.kind,
                json.dumps(sorted(set(h.rules))),
                h.detail[:500],
                h.keyword,
                h.author,
                stamp,
                stamp,
                "seed" if baseline else "new",
            ),
        )
    return new


def _target(conn: sqlite3.Connection, provider: str, target: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT cursor, scanned_at, error FROM leak_targets WHERE provider = ? AND target = ?",
        (provider, target),
    ).fetchone()
    return row


def _mark(
    conn: sqlite3.Connection,
    provider: str,
    target: str,
    now: datetime,
    cursor: str | None = None,
    error: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO leak_targets (provider, target, cursor, scanned_at, error) VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT(provider, target) DO UPDATE SET cursor = coalesce(excluded.cursor, cursor),"
        " scanned_at = excluded.scanned_at, error = excluded.error",
        (provider, target, cursor, now.isoformat(), error),
    )


def baseline(conn: sqlite3.Connection, provider: str) -> bool:
    """True until a place has finished its first run: its hits are history (one summary)."""
    return conn.execute("SELECT 1 FROM meta WHERE key = ?", (f"leaks.seeded:{provider}",)).fetchone() is None


def _seeded(conn: sqlite3.Connection, provider: str, now: datetime) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (f"leaks.seeded:{provider}", now.isoformat())
    )


# ---------------------------------------------------------------- GitHub


def github_token(config: ConfigBundle) -> str | None:
    secret = config.sources.release_defaults.auth.get("github_token") or next(
        (s.auth.get("github_token") for s in config.sources.sources if s.auth.get("github_token")), None
    )
    return secret.get_secret_value() if secret else os.environ.get("GITHUB_TOKEN")


def _gh(
    client: httpx.Client,
    token: str,
    url: str,
    params: dict[str, Any] | None = None,
    accept: str = "application/vnd.github+json",
) -> httpx.Response:
    return client.get(
        url, params=params, timeout=60.0, headers={"Accept": accept, "Authorization": f"Bearer {token}"}
    )


def keyword_re(keyword: str) -> re.Pattern[str]:
    """The keyword as a whole name: ``acme`` is not inside ``nacmeware``; a domain also matches
    its subdomains (``hub.example.com`` for ``example.com``) but not ``badexample.com``."""
    if "." in keyword:
        return re.compile(rf"(?<![\w-]){re.escape(keyword)}(?![\w-])", re.IGNORECASE)
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(keyword)}(?![A-Za-z0-9])", re.IGNORECASE)


def search_github(
    client: httpx.Client, token: str, keyword: str, sleep: Callable[[float], None]
) -> Iterator[dict[str, Any]]:
    """Code search with text fragments: a result whose fragments do not hold the keyword as a whole
    name is dropped before its file is read (GitHub also matches inside longer words)."""
    rx = keyword_re(keyword)
    accept = "application/vnd.github.text-match+json"
    params: dict[str, Any] = {"q": f'"{keyword}"', "per_page": 100}
    for page in range(1, SEARCH_PAGES + 1):
        r = _gh(client, token, "https://api.github.com/search/code", params | {"page": page}, accept)
        if r.status_code in (403, 429):  # secondary rate limit: wait once, then give up for this run
            sleep(min(int(r.headers.get("Retry-After", "60") or 60), 120))
            r = _gh(client, token, "https://api.github.com/search/code", params | {"page": page}, accept)
        r.raise_for_status()
        items = r.json().get("items") or []
        for item in items:
            fragments = [str(m.get("fragment") or "") for m in item.get("text_matches") or []]
            if not fragments or any(rx.search(f) for f in fragments):
                yield item
        if len(items) < 100:
            return
        sleep(SEARCH_PAUSE)


DOC_FILE = re.compile(
    r"\.(?:md|markdown|rst|txt|html?|adoc|ipynb)$"
    r"|(?:^|/)(?:tests?|spec|specs|__tests__|fixtures?|examples?|samples?|mocks?|demo)/"
    r"|(?:^|/)[^/]*(?:test|spec)[^/]*\.\w+$",
    re.IGNORECASE,
)  # docs, tests and examples: only unambiguous token formats count
# in documentation only unambiguous token formats count: README files are full of sample JWTs,
# example connection strings and "password: secret123"
DOC_RULES = {"private-key", "aws-access-key", "github-token", "gitlab-token", "slack-token", "slack-webhook",
             "discord-webhook", "telegram-bot-token", "google-api-key", "google-oauth-secret"}  # fmt: skip
NEAR = 15  # a secret counts when it is within this many lines of the keyword


def check_github_file(client: httpx.Client, token: str, item: dict[str, Any], keyword: str) -> Hit | None:
    """None when the file does not name the keyword as a whole name after all."""
    repo = str(item["repository"]["full_name"])
    path = str(item["path"])
    hit = Hit("github", repo, "mention", path=path, ref=str(item["sha"]), url=str(item.get("html_url") or ""),
              keyword=keyword)  # fmt: skip
    r = _gh(client, token, f"https://api.github.com/repos/{repo}/git/blobs/{item['sha']}")
    if r.status_code != 200:
        hit.detail = f"file not read (HTTP {r.status_code})"
        return hit
    data = r.json()
    if int(data.get("size") or 0) > MAX_FILE or data.get("encoding") != "base64":
        hit.detail = "file too big to check"
        return hit
    text = base64.b64decode(data.get("content") or "").decode("utf-8", errors="replace")
    rx = keyword_re(keyword)
    lines = [n for n, ln in enumerate(text.splitlines(), 1) if rx.search(ln)]
    if not lines:
        return None
    doc = bool(DOC_FILE.search(path))
    secrets = [
        s for s in find_secrets(text)
        if any(abs(s.line - n) <= NEAR for n in lines) and (not doc or s.rule in DOC_RULES)
    ]  # fmt: skip
    if secrets:
        hit.kind = "secret"
        hit.rules = sorted({s.rule for s in secrets})
        hit.detail = "; ".join(f"line {s.line}: {s.rule} {s.preview}" for s in secrets[:5])
    else:
        hit.detail = f"named on line {', '.join(map(str, lines[:5]))}"
    return hit


MAX_READS = 400  # files read per run: the core API budget is shared with release checks


def run_github(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    rules: LeaksRules,
    now: datetime,
    sleep: Callable[[float], None],
) -> tuple[list[Hit], list[str]]:
    token = github_token(config)
    if not token:
        return [], ["github: GITHUB_TOKEN is needed for code search"]
    seen_blobs = {
        (r[0], r[1]) for r in conn.execute("SELECT target, ref FROM leak_hits WHERE provider = 'github'")
    }
    hits: list[Hit] = []
    notes: list[str] = []
    reads = 0
    for keyword in rules.keywords:
        count = 0
        try:
            for item in search_github(client, token, keyword, sleep):
                repo = str(item["repository"]["full_name"])
                if any(re.search(rx, repo, re.IGNORECASE) for rx in rules.exclude_repos):
                    continue
                count += 1
                if (repo, str(item["sha"])) in seen_blobs:
                    continue  # this version of the file was checked already
                if reads >= MAX_READS:
                    continue  # the rest on the next run
                reads += 1
                checked = check_github_file(client, token, item, keyword)
                seen_blobs.add((repo, str(item["sha"])))
                if checked is not None:
                    hits.append(checked)
        except httpx.HTTPError as exc:
            notes.append(f"github {keyword!r}: {type(exc).__name__}")
            _mark(conn, "github", keyword, now, error=type(exc).__name__)
            continue
        _mark(conn, "github", keyword, now, cursor=str(count))
        notes.append(f"github {keyword!r}: {count} files")
        sleep(SEARCH_PAUSE)
    return hits, notes


# ---------------------------------------------------------------- gitleaks and git


def gitleaks_path() -> str | None:
    return shutil.which("gitleaks")


def gitleaks(
    repo: Path, binary: str, *, since: str | None = None, timeout: int = 1800, is_git: bool = True
) -> list[dict[str, Any]]:
    """Findings of gitleaks (redacted) for a git repository (all branches) or a plain folder."""
    with tempfile.TemporaryDirectory(prefix="waldo-gitleaks-") as tmp:
        report = Path(tmp) / "report.json"
        common = [
            "--redact",
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            "0",
            "--log-level",
            "error",
        ]
        if is_git:
            log_opts = "--all" + (f" --since={since}" if since else "")
            args = [binary, "git", str(repo), *common, "--log-opts", log_opts]
        else:
            args = [binary, "dir", str(repo), *common]
        done = subprocess.run(args, capture_output=True, timeout=timeout, check=False)  # noqa: S603
        if done.returncode != 0 or not report.exists():
            last = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
            raise RuntimeError(f"gitleaks failed: {last[0][:200]}")
        data = json.loads(report.read_text() or "[]")
    return data if isinstance(data, list) else []


def _askpass(data_dir: Path) -> Path:
    """GIT_ASKPASS that answers with the token from the environment: it never sits in a URL or a file."""
    path = data_dir / "leaks" / "askpass.sh"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(
        '#!/bin/sh\ncase "$1" in Username*) echo oauth2 ;; *) printf \'%s\\n\' "$WALDO_GIT_TOKEN" ;; esac\n'
    )
    path.chmod(0o700)
    return path


def _git(args: list[str], env: dict[str, str], timeout: int = 900) -> None:
    git = shutil.which("git") or "git"
    done = subprocess.run([git, *args], capture_output=True, timeout=timeout, env=env, check=False)  # noqa: S603
    if done.returncode != 0:
        last = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
        raise RuntimeError(f"git {args[0]} failed: {last[0][:200]}")


def gitlab_projects(client: httpx.Client, gl: LeaksGitlab, token: str) -> Iterator[dict[str, Any]]:
    base = str(gl.url).rstrip("/") + "/api/v4"
    headers = {"PRIVATE-TOKEN": token}
    params: dict[str, Any] = {
        "per_page": 100,
        "archived": "false",
        "statistics": "true",
        "order_by": "id",
        "sort": "asc",
        "pagination": "keyset",
        "simple": "false",
    }
    urls = [f"{base}/groups/{quote(g, safe='')}/projects" for g in gl.groups] or [f"{base}/projects"]
    for url in urls:
        p = dict(params, include_subgroups="true") if gl.groups else dict(params)
        next_url: str | None = url
        while next_url:
            r = client.get(next_url, params=p if next_url == url else None, headers=headers, timeout=60.0)
            r.raise_for_status()
            yield from r.json()
            link = r.links.get("next", {}).get("url")
            next_url = link if isinstance(link, str) else None


def run_gitlab(
    conn: sqlite3.Connection,
    client: httpx.Client,
    gl: LeaksGitlab,
    data_dir: Path,
    now: datetime,
    *,
    only: str | None = None,
) -> tuple[list[Hit], list[str]]:
    token = os.environ.get(gl.token_env)
    if not token:
        return [], [f"gitlab: {gl.token_env} is not set in .env"]
    binary = gitleaks_path()
    if binary is None:
        return [], ["gitlab: gitleaks is not installed (brew install gitleaks)"]
    env = {
        **os.environ,
        "GIT_ASKPASS": str(_askpass(data_dir)),
        "WALDO_GIT_TOKEN": token,
        "GIT_TERMINAL_PROMPT": "0",
    }
    if gl.ca_file:
        env["GIT_SSL_CAINFO"] = gl.ca_file
    if not gl.verify_tls:
        env["GIT_SSL_NO_VERIFY"] = "true"
    clones = data_dir / "leaks" / "gitlab"
    clones.mkdir(parents=True, exist_ok=True, mode=0o700)
    deadline = time.monotonic() + gl.budget_minutes * 60
    hits: list[Hit] = []
    notes: list[str] = []
    scanned = skipped = 0
    try:
        projects = list(gitlab_projects(client, gl, token))
    except httpx.HTTPError as exc:
        return [], [f"gitlab: listing projects failed: {type(exc).__name__}"]
    for p in projects:
        path = str(p.get("path_with_namespace") or p.get("id"))
        if only and path != only:
            continue
        if any(re.search(rx, path, re.IGNORECASE) for rx in gl.exclude) or p.get("empty_repo"):
            continue
        activity = str(p.get("last_activity_at") or "")
        state = _target(conn, "gitlab", path)
        if not only and state and state["cursor"] == activity and not state["error"]:
            continue  # nothing new since the last scan
        if (
            not only
            and state
            and state["scanned_at"]
            and now - datetime.fromisoformat(state["scanned_at"]) < gl.every
            and not state["error"]
        ):
            continue
        size = int(((p.get("statistics") or {}).get("repository_size")) or 0)
        if size > gl.max_repo_mb * 1024 * 1024:
            skipped += 1
            _mark(conn, "gitlab", path, now, cursor=activity, error=f"skipped: {size // 2**20} MB")
            continue
        if not only and time.monotonic() > deadline:
            notes.append("gitlab: time budget used, the rest goes on next cycle")
            break
        mirror = clones / f"{p['id']}.git"
        try:
            if mirror.exists():
                _git(
                    ["--git-dir", str(mirror), "fetch", "--prune", "--quiet", "origin", "+refs/*:refs/*"], env
                )
            else:
                _git(["clone", "--mirror", "--quiet", str(p["http_url_to_repo"]), str(mirror)], env)
            since = None if (state is None or state["error"]) else (state["scanned_at"] or "")[:10] or None
            findings = gitleaks(mirror, binary, since=since)
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
            _mark(conn, "gitlab", path, now, error=str(exc)[:200])
            notes.append(f"gitlab {path}: {str(exc)[:120]}")
            continue
        web = str(p.get("web_url") or "")
        for f in findings:
            commit = str(f.get("Commit") or "")
            file = str(f.get("File") or "")
            hits.append(
                Hit(
                    "gitlab",
                    path,
                    "secret",
                    path=file,
                    ref=commit[:12],
                    url=f"{web}/-/blob/{commit}/{file}#L{f.get('StartLine')}" if web and commit else web,
                    rules=[str(f.get("RuleID") or "secret")],
                    detail=f"line {f.get('StartLine')}, commit {commit[:8]} {str(f.get('Date') or '')[:10]}",
                    author=str(f.get("Author") or "") or None,
                )
            )
        _mark(conn, "gitlab", path, now, cursor=activity)
        scanned += 1
    notes.append(f"gitlab: {scanned} projects scanned, {skipped} too big, {len(projects)} seen")
    return hits, notes


# ---------------------------------------------------------------- web


def run_web(conn: sqlite3.Connection, client: httpx.Client, now: datetime) -> tuple[list[Hit], list[str]]:
    recent = (now - timedelta(days=7)).isoformat()
    names = [
        r[0] for r in conn.execute("SELECT DISTINCT name FROM exposure_names WHERE seen_at >= ?", (recent,))
    ]
    hits: list[Hit] = []
    for name in names:
        for path, looks in (("/.git/HEAD", _git_head), ("/.env", _env_file)):
            try:
                r = client.get(f"https://{name}{path}", timeout=10.0, follow_redirects=False)
            except httpx.HTTPError:
                continue
            if r.status_code == 200 and looks(r.text[:2000], r.headers.get("content-type", "")):
                hits.append(
                    Hit(
                        "web",
                        name,
                        "exposed",
                        path=path,
                        url=f"https://{name}{path}",
                        rules=["git-exposed" if path.startswith("/.git") else "env-exposed"],
                        detail="served publicly",
                    )
                )
    return hits, [f"web: {len(names)} host names checked"]


def _git_head(body: str, ctype: str) -> bool:
    return bool(re.match(r"^(?:ref: refs/|[0-9a-f]{40}\s*$)", body.strip()))


def _env_file(body: str, ctype: str) -> bool:
    if "html" in ctype.lower():
        return False
    pairs = [ln for ln in body.splitlines() if re.match(r"^[A-Z][A-Z0-9_]{2,}=", ln)]
    return len(pairs) >= 2


# ---------------------------------------------------------------- messages


@dataclass
class LeakRow:
    id: int
    provider: str
    target: str
    path: str
    kind: str
    rules: list[str]
    detail: str
    url: str | None
    author: str | None
    first_seen: str


def open_hits(
    conn: sqlite3.Connection, *, status: tuple[str, ...] = ("new", "sent", "seed")
) -> list[LeakRow]:
    marks = ",".join("?" * len(status))
    rows = conn.execute(
        f"SELECT id, provider, target, path, kind, rules, detail, url, author, first_seen FROM leak_hits"  # noqa: S608
        f" WHERE status IN ({marks})"
        " ORDER BY CASE kind WHEN 'exposed' THEN 0 WHEN 'secret' THEN 1 ELSE 2 END,"
        " first_seen DESC",
        status,
    ).fetchall()
    return [LeakRow(r[0], r[1], r[2], r[3], r[4], json.loads(r[5]), r[6], r[7], r[8], r[9]) for r in rows]


ICON = {"exposed": "🚨", "secret": "🔑", "mention": "👁"}


def line_html(h: LeakRow) -> str:
    e = html.escape
    where = f"{h.target}/{h.path}" if h.path else h.target
    link = f'<a href="{e(h.url)}">{e(where)}</a>' if h.url else e(where)
    what = ", ".join(h.rules) or h.kind
    by = f" · {e(h.author)}" if h.author else ""
    return f"{ICON[h.kind]} #{h.id} {link}\n    {e(what)} · {e(h.detail[:160])}{by}"


def message(rows: list[LeakRow], title: str) -> str:
    secrets = [r for r in rows if r.kind != "mention"]
    mentions = [r for r in rows if r.kind == "mention"]
    counts = [f"{len(secrets)} secrets or exposures"] + ([f"{len(mentions)} mentions"] if mentions else [])
    head = f"🔐 <b>{html.escape(title)}</b>: {', '.join(counts)}"
    lines = [head, ""]
    shown = (secrets + mentions)[:15]
    lines += [line_html(r) for r in shown]
    if len(rows) > len(shown):
        lines.append(f"\n… +{len(rows) - len(shown)}: waldo leaks")
    lines.append(
        "\n<i>Values are never stored or sent. Rotate a real secret first, then clean the history.</i>"
    )
    return "\n".join(lines)


def _send(client: httpx.Client, config: ConfigBundle, rules: LeaksRules, text: str) -> None:
    from waldo.notify.channels import SendError
    from waldo.reports import _send as send

    for ref in rules.channels:
        try:
            send(client, config, ref, text)
        except SendError as exc:
            log.warning("leaks message failed", channel=ref, error=str(exc))


# ---------------------------------------------------------------- the run


@dataclass
class LeaksReport:
    new: int = 0
    notes: list[str] = field(default_factory=list)


def run_leaks(
    conn: sqlite3.Connection,
    client: httpx.Client,
    config: ConfigBundle,
    data_dir: Path | None,
    now: datetime,
    *,
    force: bool = False,
    places: tuple[str, ...] = ("github", "gitlab", "web"),
    sleep: Callable[[float], None] = time.sleep,
) -> LeaksReport | None:
    rules = config.rules.leaks
    if rules is None:
        return None
    last = conn.execute("SELECT value FROM meta WHERE key = ?", (LAST_KEY,)).fetchone()
    report = LeaksReport()
    due = force or not last or now - datetime.fromisoformat(last[0]) >= rules.every
    jobs: list[tuple[str, Callable[[], tuple[list[Hit], list[str]]]]] = []
    if "github" in places and rules.github and due:
        jobs.append(("github", lambda: run_github(conn, client, config, rules, now, sleep)))
    if "gitlab" in places and rules.gitlab is not None and data_dir is not None:
        gl = rules.gitlab  # every cycle: a project is due after new activity, within the time budget
        jobs.append(("gitlab", lambda: run_gitlab(conn, client, gl, data_dir, now)))
    if "web" in places and rules.web and due:
        jobs.append(("web", lambda: run_web(conn, client, now)))
    for provider, job in jobs:
        first = baseline(conn, provider)
        hits, notes = job()
        report.notes += notes
        new = store(conn, hits, now, baseline=first)
        report.new += new
        if first:
            _seeded(conn, provider, now)
            counts = dict(conn.execute(
                "SELECT kind = 'mention', count(*) FROM leak_hits WHERE provider = ? AND status = 'seed'"
                " GROUP BY 1",
                (provider,),
            ).fetchall())  # fmt: skip
            serious, mentions = counts.get(0, 0), counts.get(1, 0)
            if serious:  # a clean baseline is no news: mentions are only listed (waldo leaks --all)
                _send(client, config, rules,
                      f"🔐 <b>Leaks, first {provider} scan</b>: {serious} secrets or exposures,"
                      f" {mentions} mentions.\nThis is the starting point: <code>waldo leaks</code>"
                      " (and <code>--all</code> for mentions)."
                      " From now on only new secrets and exposures are sent.")  # fmt: skip
    fresh = open_hits(conn, status=("new",))
    serious = [r for r in fresh if r.kind != "mention"]  # mentions: waldo leaks --all, never a message
    if serious:
        _send(client, config, rules, message(serious, "New leak findings"))
    if fresh:
        conn.executemany("UPDATE leak_hits SET status = 'sent' WHERE id = ?", [(r.id,) for r in fresh])
    if due and any(p in places for p in ("github", "web")):
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
            " value = excluded.value",
            (LAST_KEY, now.isoformat()),
        )
    if jobs:
        log.info("leaks checked", new=report.new, notes=report.notes[-5:])
    return report


def scan_local(path: Path) -> list[Hit]:
    """One-off: a folder or a git repository on this machine, printed and not stored."""
    binary = gitleaks_path()
    if binary is None:
        raise RuntimeError("gitleaks is not installed (brew install gitleaks)")
    is_git = (path / ".git").exists() or ((path / "HEAD").exists() and (path / "objects").is_dir())
    out = []
    for f in gitleaks(path, binary, is_git=is_git):
        commit = str(f.get("Commit") or "")
        out.append(
            Hit(
                "local",
                str(path),
                "secret",
                path=str(f.get("File") or ""),
                ref=commit[:12],
                rules=[str(f.get("RuleID") or "secret")],
                detail=f"line {f.get('StartLine')}" + (f", commit {commit[:8]}" if commit else ""),
                author=str(f.get("Author") or "") or None,
            )
        )
    return out


def reset(conn: sqlite3.Connection, provider: str) -> int:
    """Forget one place: its findings, its progress, its baseline. The next run starts afresh."""
    n = conn.execute("DELETE FROM leak_hits WHERE provider = ?", (provider,)).rowcount
    conn.execute("DELETE FROM leak_targets WHERE provider = ?", (provider,))
    conn.execute("DELETE FROM meta WHERE key = ?", (f"leaks.seeded:{provider}",))
    if provider in ("github", "web"):
        conn.execute("DELETE FROM meta WHERE key = ?", (LAST_KEY,))
    return n
