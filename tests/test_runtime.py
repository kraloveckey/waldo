import os
import sqlite3
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from filelock import FileLock
from typer.testing import CliRunner

from waldo import heartbeat
from waldo.cli import EXIT_ALREADY_RUNNING, app
from waldo.config.loader import load_config
from waldo.core.models import Level, Threat
from waldo.envfile import EnvFileError, parse_env_file
from waldo.paths import resolve_paths
from waldo.runner import AlreadyRunningError, Runner

cli = CliRunner()


def test_env_file_parsing() -> None:
    values = parse_env_file("# c\nA=1\nexport B=\"two words\"\nC='x#y'\nD=val # comment\nE=\n")
    assert values == {"A": "1", "B": "two words", "C": "x#y", "D": "val", "E": ""}
    with pytest.raises(EnvFileError, match="line 1"):
        parse_env_file("not a pair")


def test_paths_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WALDO_DATA_DIR", str(tmp_path / "env"))
    p = resolve_paths(config_dir=tmp_path / "opt")
    assert p.config_source == "option" and p.config_dir == tmp_path / "opt"
    assert p.data_source == "env WALDO_DATA_DIR"


def test_heartbeat_adds_status_and_keeps_token() -> None:
    seen: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert heartbeat.push(client, "https://kuma.example/api/push/TOKEN?status=up&msg=OK&ping=", "up", "hi")
    assert seen[0].path == "/api/push/TOKEN"
    assert seen[0].params["status"] == "up" and seen[0].params["msg"] == "hi"


def test_heartbeat_failure_does_not_raise() -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    assert heartbeat.push(client, "https://kuma.example/api/push/T", "up", "x") is False


def test_run_once_collects_sends_heartbeat_and_audits(config_dir: Path, tmp_path: Path) -> None:
    kev = (Path(__file__).parent / "fixtures" / "kev" / "catalog.json").read_bytes()
    epss = (Path(__file__).parent / "fixtures" / "epss" / "epss_scores-current.csv.gz").read_bytes()
    kuma: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "kuma.example":
            kuma.append(str(request.url))
            return httpx.Response(200)
        if request.url.path.endswith("deltaLog.json"):
            return httpx.Response(200, content=b"[]")
        if request.url.path.endswith("README.md"):
            return httpx.Response(200, content=poc)
        if request.url.path.endswith(".csv.gz"):
            return httpx.Response(200, content=epss)
        if request.url.host == "api.github.com" and request.url.path == "/advisories":
            return httpx.Response(200, json=[])
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json={"tree": []})
        if request.url.path == "/search/repositories":
            return httpx.Response(200, json={"items": []})
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
        if request.url.host == "vulnerability.circl.lu":
            return httpx.Response(200, json={"data": []})
        if request.url.host == "euvdservices.enisa.europa.eu":
            return httpx.Response(200, json={"items": [], "total": 0})
        if request.url.path.endswith("modules_metadata_base.json"):
            return httpx.Response(200, json={})
        if request.url.path.endswith("files_exploits.csv"):
            return httpx.Response(200, content=b"id,file,description,date_published,codes\n")
        if request.url.path.endswith("cves.json"):
            return httpx.Response(200, content=b"")
        if "kev" not in request.url.path.lower() and "known_exploited" not in request.url.path.lower():
            return httpx.Response(
                200, content=b"<rss version='2.0'><channel><title>x</title></channel></rss>"
            )
        return httpx.Response(200, content=kev)

    poc = (Path(__file__).parent / "fixtures" / "poc_github" / "README.md").read_bytes()
    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = load_config(config_dir, env={"UPTIME_KUMA_PUSH_URL": "https://kuma.example/api/push/T"})
    assert result.bundle is not None
    paths = resolve_paths(config_dir, tmp_path / "data")
    assert Runner(paths, result.bundle, client).run(once=True) == 0
    assert len(kuma) == 1 and "status=up" in kuma[0] and "events%3D" in kuma[0]
    with closing(sqlite3.connect(paths.db_file)) as db:
        actions = [r[0] for r in db.execute("SELECT action FROM audit_log ORDER BY id")]
        events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    # kev, cvelist, NVD, GHSA, OSV, EPSS, PoC search, PoC index, Exploit-DB, Metasploit, Nuclei, CIRCL,
    # Sigma, EUVD and the ten RSS feeds of the example
    assert actions == ["start"] + ["collect"] * 24 + ["cycle", "stop"]
    assert events > 10


def test_second_instance_is_refused(config_dir: Path, tmp_path: Path) -> None:
    result = load_config(config_dir, env={})
    assert result.bundle is not None
    paths = resolve_paths(config_dir, tmp_path / "data")
    paths.data_dir.mkdir(parents=True)
    with FileLock(paths.lock_file), pytest.raises(AlreadyRunningError):
        Runner(paths, result.bundle).run(once=True)


def test_cli_validate_examples() -> None:
    res = cli.invoke(app, ["--config-dir", "config", "config", "validate", "--example", "--no-env"])
    assert res.exit_code == 0, res.output
    assert "OK: 0 error(s), 0 warning(s)" in res.output


def test_cli_validate_strict_fails_on_warnings(config_dir: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TELEGRAM", "DISCORD", "SMTP"))}
    res = cli.invoke(app, ["--config-dir", str(config_dir), "config", "validate", "--strict"], env=env)
    assert res.exit_code == 1
    assert "FAILED" in res.output


def test_cli_run_refused_while_locked(config_dir: Path, tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    with FileLock(data / "waldo.lock"):
        res = cli.invoke(app, ["--config-dir", str(config_dir), "--data-dir", str(data), "run", "--once"])
    assert res.exit_code == EXIT_ALREADY_RUNNING


def test_threat_fingerprint_changes_on_kev() -> None:
    t = Threat(key="CVE-2026-1", title="x", cvss=9.8)
    assert t.fingerprint() != t.model_copy(update={"kev": True}).fingerprint()
    assert Level.CRITICAL > Level.HIGH


def test_env_file_reports_shadowed_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from waldo.envfile import load_env_file

    env = tmp_path / ".env"
    env.write_text("WALDO_T_A=1\nWALDO_T_B=2\nWALDO_T_C=3\nWALDO_T_D=4\n")
    env.chmod(0o600)
    monkeypatch.setenv("WALDO_T_B", "")
    monkeypatch.setenv("WALDO_T_C", "other")
    monkeypatch.setenv("WALDO_T_D", "4")
    monkeypatch.delenv("WALDO_T_A", raising=False)
    loaded, shadowed = load_env_file(env)
    assert loaded == ["WALDO_T_A"]
    assert shadowed == {"WALDO_T_B": "empty", "WALDO_T_C": "different value"}
    monkeypatch.delenv("WALDO_T_A")


def test_banner_plain_and_version_command(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from waldo.banner import HELMET, banner
    from waldo.cli import app

    plain = banner("1.2.3", ["details"], color=False)
    assert "\033[" not in plain and "Waldo 1.2.3" in plain and len(plain.splitlines()) == len(HELMET)
    assert "\033[38;2;" in banner("1.2.3", color=True)
    result = CliRunner().invoke(app, ["--config-dir", str(tmp_path), "version"])
    assert result.exit_code == 0 and "Waldo " in result.output


def test_logo_protocols(monkeypatch: pytest.MonkeyPatch) -> None:
    from waldo import banner as b

    for var in ("TERM_PROGRAM", "LC_TERMINAL", "TERM", "KITTY_WINDOW_ID", "TMUX", "STY", "WALDO_LOGO"):
        monkeypatch.delenv(var, raising=False)
    assert b.image_protocol() is None
    monkeypatch.setenv("TERM_PROGRAM", "iTerm.app")
    assert b.image_protocol() == "iterm"
    assert b.image_sequence("iterm").startswith("\033]1337;File=inline=1;")
    monkeypatch.setenv("TMUX", "/tmp/tmux")
    assert b.image_protocol() is None
    monkeypatch.delenv("TMUX")
    monkeypatch.setenv("TERM_PROGRAM", "ghostty")
    seq = b.image_sequence("kitty")
    assert seq.startswith("\033_Ga=T,f=100,c=10,") and seq.endswith("\033\\")
    monkeypatch.setenv("WALDO_LOGO", "text")
    assert b.image_protocol() is None
    assert b._logo_png()[:8] == b"\x89PNG\r\n\x1a\n"


def test_stale_sources_mark_the_heartbeat_down(tmp_path: Path, config_dir: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from waldo.config.loader import load_config
    from waldo.runner import stale_sources
    from waldo.store import connect, migrate

    bundle = load_config(config_dir, env={}).bundle
    assert bundle is not None
    conn = connect(tmp_path / "h.db")
    migrate(conn)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    rows = [
        ("cisa-kev", now - timedelta(hours=7), now - timedelta(minutes=5)),  # stale: failing 7 h
        ("osv", now - timedelta(hours=1), now - timedelta(minutes=5)),  # failing, but briefly
        ("ghsa", now - timedelta(minutes=5), now - timedelta(hours=9)),  # recovered
    ]
    for source, ok, error in rows:
        conn.execute("INSERT INTO sources_state (source_id, last_ok_at, last_error_at) VALUES (?, ?, ?)",
                     (source, ok.isoformat(), error.isoformat()))  # fmt: skip
    active = {s.id for s in bundle.sources.sources if s.active}
    assert {"cisa-kev", "osv", "ghsa"} <= active, active
    assert stale_sources(conn, bundle, now) == ["cisa-kev"]
