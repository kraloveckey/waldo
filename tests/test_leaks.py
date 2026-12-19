"""Leaked secrets and internal names (ADR-053)."""

from __future__ import annotations

import base64
import dataclasses
import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from conftest import replace_in
from test_notify import ENV, FakeApis
from waldo import leaks
from waldo.config.loader import ConfigBundle, load_config
from waldo.store import connect, migrate

NOW = datetime(2026, 12, 15, 10, tzinfo=UTC)
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
CONFIG_PY = f"""DB = "postgres://waldo:S3cr3tPassw0rd@db.corp.example:5432/app"
GITHUB = "{TOKEN}"
API_URL = "https://api.corp.example"
password = "${{DB_PASSWORD}}"
"""


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "l.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "escalation:\n",
               "leaks:\n  keywords: [corp.example]\n  exclude_repos: ['^corp/']\n"
               "  channels: [tg-security:critical]\n\nescalation:\n")  # fmt: skip
    result = load_config(config_dir, env=ENV | {"GITHUB_TOKEN": "t"})
    assert result.bundle is not None, result.issues
    return result.bundle


def test_rules_find_secrets_and_mask_them() -> None:
    hits = leaks.find_secrets(CONFIG_PY)
    assert [(h.rule, h.line) for h in hits] == [("url-credentials", 1), ("github-token", 2)]
    assert all(TOKEN not in h.preview and "S3cr3t" not in h.preview for h in hits)
    assert hits[1].preview == "ghp… (40 chars)"
    assert leaks.find_secrets('password = "changeme"\napi_key: "<your key>"') == []


def github_api(blobs: dict[str, str], calls: list[str]) -> Any:
    items = [
        {"path": "settings.py", "sha": "b1", "html_url": "https://github.com/someone/app/blob/main/settings.py",
         "repository": {"full_name": "someone/app"}},
        {"path": "README.md", "sha": "b2", "html_url": "https://github.com/other/notes/blob/main/README.md",
         "repository": {"full_name": "other/notes"}},
        {"path": "x.py", "sha": "b3", "html_url": "u", "repository": {"full_name": "corp/site"}},  # excluded
    ]  # fmt: skip
    apis = FakeApis()

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/search/code":
            assert request.url.params["q"] == '"corp.example"'
            return httpx.Response(200, json={"items": items})
        if request.url.path.startswith("/repos/") and "/git/blobs/" in request.url.path:
            sha = request.url.path.rsplit("/", 1)[1]
            text = blobs[sha].encode()
            return httpx.Response(200, json={"size": len(text), "encoding": "base64",
                                             "content": base64.b64encode(text).decode()})  # fmt: skip
        return apis(request)

    handler.apis = apis  # type: ignore[attr-defined]
    return handler


def test_github_first_run_is_a_baseline_then_new_files_are_sent(conn: sqlite3.Connection,
                                                                bundle: ConfigBundle) -> None:  # fmt: skip
    calls: list[str] = []
    handler = github_api({"b1": CONFIG_PY, "b2": "see https://wiki.corp.example for more"}, calls)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = leaks.run_leaks(conn, client, bundle, None, NOW, sleep=lambda _: None)
        assert report is not None and report.new == 2
        sent = handler.apis.to("api.telegram.org")
        assert len(sent) == 1 and "first github scan" in sent[0]["text"]  # one summary, no details
        rows = leaks.open_hits(conn)
        assert [(r.target, r.kind, r.rules) for r in rows] == [
            ("someone/app", "secret", ["github-token", "url-credentials"]),
            ("other/notes", "mention", []),
        ]
        assert "line 1: url-credentials" in rows[0].detail and "S3cr3t" not in rows[0].detail
        # the same blob is not read again; a changed file is
        calls.clear()
        handler2 = github_api({"b1": CONFIG_PY, "b2": "x", "b9": CONFIG_PY}, calls)
        report2 = leaks.run_leaks(conn, client, bundle, None, NOW + timedelta(hours=1), sleep=lambda _: None)
        assert report2 is not None and report2.new == 0 and calls == []  # not due yet (every 6 h)
    with httpx.Client(transport=httpx.MockTransport(handler2)) as client:
        leaks.run_leaks(conn, client, bundle, None, NOW + timedelta(hours=7), sleep=lambda _: None)
    assert not [c for c in calls if "/git/blobs/" in c]  # b1, b2 known; corp/ excluded
    assert handler2.apis.to("api.telegram.org") == []


def test_new_findings_message_never_holds_a_value(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    leaks._seeded(conn, "github", NOW)
    handler = github_api({"b1": CONFIG_PY, "b2": "corp.example"}, [])
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        leaks.run_leaks(conn, client, bundle, None, NOW, sleep=lambda _: None)
    text = handler.apis.to("api.telegram.org")[0]["text"]
    assert text.startswith("🔐 <b>New leak findings</b>: 1 secrets or exposures\n")  # mentions: not sent
    assert "someone/app/settings.py" in text and TOKEN not in text and "S3cr3tPassw0rd" not in text
    assert {r.kind for r in leaks.open_hits(conn, status=("sent",))} == {"secret", "mention"}


def test_web_finds_an_exposed_git_folder(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO exposure_names (name, ip, seen_at) VALUES ('dev.corp.example', '1.2.3.4', ?)",
        (NOW.isoformat(),),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        return httpx.Response(200, text="<html>not found</html>", headers={"content-type": "text/html"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        hits, _ = leaks.run_web(conn, client, NOW)
    assert [(h.target, h.path, h.kind) for h in hits] == [("dev.corp.example", "/.git/HEAD", "exposed")]


def test_gitlab_scans_changed_projects_with_gitleaks(conn: sqlite3.Connection, tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    from waldo.config.schema import LeaksGitlab

    gl = LeaksGitlab(url="https://gitlab.corp.example", exclude=["^sandbox/"])  # type: ignore[arg-type]
    monkeypatch.setenv("GITLAB_TOKEN", "glpat-secret")
    monkeypatch.setattr(leaks, "gitleaks_path", lambda: "/usr/bin/gitleaks")
    gits: list[list[str]] = []
    monkeypatch.setattr(leaks, "_git", lambda args, env, timeout=900: gits.append(args))
    found = [
        {
            "RuleID": "generic-api-key",
            "File": "app/.env",
            "StartLine": 3,
            "Commit": "abcdef1234567890",
            "Author": "dev",
            "Date": "2025-01-02T03:04:05Z",
            "Secret": "REDACTED",
            "Match": "KEY=REDACTED",
        }
    ]
    monkeypatch.setattr(leaks, "gitleaks", lambda repo, binary, since=None, **k: found)  # fmt: skip
    projects = [
        {"id": 1, "path_with_namespace": "team/app", "last_activity_at": "2026-12-14T00:00:00Z",
         "http_url_to_repo": "https://gitlab.corp.example/team/app.git", "web_url": "https://gitlab.corp.example/team/app",
         "statistics": {"repository_size": 1000}},
        {"id": 2, "path_with_namespace": "sandbox/x", "last_activity_at": "2026-12-14T00:00:00Z",
         "http_url_to_repo": "u", "web_url": "w", "statistics": {"repository_size": 1}},
    ]  # fmt: skip

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["PRIVATE-TOKEN"] == "glpat-secret"
        return httpx.Response(200, json=projects)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        hits, _notes = leaks.run_gitlab(conn, client, gl, tmp_path, NOW)
        assert [(h.target, h.path, h.rules) for h in hits] == [("team/app", "app/.env", ["generic-api-key"])]
        assert hits[0].url == "https://gitlab.corp.example/team/app/-/blob/abcdef1234567890/app/.env#L3"
        assert gits[0][:3] == ["clone", "--mirror", "--quiet"] and "glpat" not in json.dumps(gits)
        again, _ = leaks.run_gitlab(conn, client, gl, tmp_path, NOW + timedelta(days=2))
    assert again == [] and len(gits) == 1  # no new activity: not scanned again
    askpass = (tmp_path / "leaks" / "askpass.sh").read_text()
    assert "glpat" not in askpass and "$WALDO_GIT_TOKEN" in askpass
    assert dataclasses.asdict(hits[0])["detail"] == "line 3, commit abcdef12 2025-01-02"


def test_whole_names_and_secrets_near_the_name_only() -> None:
    rx = leaks.keyword_re("acme")
    assert rx.search("https://git.acme.dev/x") and not rx.search("nacmeware/udacity")
    dom = leaks.keyword_re("corp.example")
    assert (
        dom.search("hub.corp.example")
        and not dom.search("badcorp.example")
        and not dom.search("corp.examples")
    )

    def fake(text: str, path: str) -> leaks.Hit | None:
        blob = base64.b64encode(text.encode()).decode()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"size": len(text), "encoding": "base64", "content": blob})

        item = {"path": path, "sha": "s", "html_url": "u", "repository": {"full_name": "a/b"}}
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            return leaks.check_github_file(client, "t", item, "corp.example")

    far = "url = 'https://api.corp.example'\n" + "x = 1\n" * 40 + f'GH = "{TOKEN}"\n'
    assert fake(far, "app.py").kind == "mention"  # type: ignore[union-attr]
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
    readme = f'see https://corp.example\n\n    curl -H "Authorization: Bearer {jwt}"\n'
    assert fake(readme, "README.md").kind == "mention"  # type: ignore[union-attr]  # sample JWT in docs
    assert fake("nothing about us", "a.py") is None  # GitHub matched inside a longer word
    test = "host = 'corp.example'\n$data = ['password' => 'qwerty123'];\n"
    assert fake(test, "tests/application/RegisterControllerTest.php").kind == "mention"  # type: ignore[union-attr]
    assert fake(test, "config/app.php").kind == "secret"  # type: ignore[union-attr]
    test = "host = 'corp.example'\n$data = ['password' => 'qwerty123'];\n"
    assert fake(test, "tests/application/RegisterControllerTest.php").kind == "mention"  # type: ignore[union-attr]
    assert fake(test, "config/app.php").kind == "secret"  # type: ignore[union-attr]


def test_cli_groups_mentions_per_repository_and_dismisses_a_repo(config_dir: Path, tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from waldo.cli import app

    data = tmp_path / "data"
    data.mkdir()
    base = ["--config-dir", str(config_dir), "--data-dir", str(data)]
    runner = CliRunner()
    assert runner.invoke(app, [*base, "leaks"]).exit_code == 0  # creates the database
    db = connect(data / "waldo.db")
    migrate(db)
    hits = [
        leaks.Hit("github", "someone/java", "mention", path=f"src/A{i}.java", ref=str(i)) for i in range(5)
    ]
    hits.append(
        leaks.Hit("github", "other/app", "secret", path="cfg.py", rules=["github-token"], detail="line 2")
    )
    leaks.store(db, hits, NOW, baseline=False)
    db.close()
    out = runner.invoke(app, [*base, "leaks", "--all"]).output
    assert "other/app/cfg.py" in out and "5 files  someone/java  https://github.com/someone/java" in out
    assert "A3.java" not in out  # one line per repository
    assert "A3.java" in runner.invoke(app, [*base, "leaks", "--repo", "someone/java"]).output
    assert "dismissed: 5" in runner.invoke(app, [*base, "leaks", "dismiss", "--repo", "someone/java"]).output
    assert "someone/java" not in runner.invoke(app, [*base, "leaks", "--all"]).output
    assert "dismissed: 0" in runner.invoke(app, [*base, "leaks", "dismiss", "--mentions"]).output
    assert "other/app/cfg.py" in runner.invoke(app, [*base, "leaks"]).output  # secrets stay


def test_a_clean_first_scan_sends_nothing(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    handler = github_api({"b1": "see https://corp.example", "b2": "corp.example docs"}, [])
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = leaks.run_leaks(conn, client, bundle, None, NOW, sleep=lambda _: None)
    assert report is not None and report.new == 2
    assert handler.apis.to("api.telegram.org") == []  # only mentions: listed, no message
