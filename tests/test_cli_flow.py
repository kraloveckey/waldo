"""The CLI as a person uses it, end to end, on the example config with every server mocked.

collect → seed → look (findings, explain, preview, digest, dashboard, report) → act (done, snooze,
undo, mute, watch add/off/on/set-version/remove, leaks, backup) → send (test-notify, report --send)
→ replay. Each step must exit cleanly; the important ones are checked for their effect.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from typer.testing import CliRunner

from test_notify import ENV
from waldo.cli import app

FIX = Path(__file__).parent / "fixtures"
cli = CliRunner()


class Net:
    """Every server Waldo talks to, answering like the real one."""

    def __init__(self) -> None:
        self.kev = (FIX / "kev" / "catalog.json").read_bytes()
        self.epss = (FIX / "epss" / "epss_scores-current.csv.gz").read_bytes()
        self.poc = (FIX / "poc_github" / "README.md").read_bytes()
        self.sent: list[tuple[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "api.telegram.org":
            self.sent.append(
                ("telegram", json.loads(request.content) if request.content[:1] == b"{" else None)
            )
            if path.endswith("/getUpdates"):
                return httpx.Response(200, json={"ok": True, "result": []})
            if path.endswith("/getChat"):
                return httpx.Response(
                    200, json={"ok": True, "result": {"id": -100, "title": "Waldo", "is_forum": True}}
                )
            return httpx.Response(
                200, json={"ok": True, "result": {"message_id": 5, "username": "example_bot"}}
            )
        if host in ("discord.com", "discordapp.com"):
            self.sent.append(("discord", json.loads(request.content) if request.content else None))
            return httpx.Response(200, json={"id": "9"})
        if host == "kuma.example":
            return httpx.Response(200, json={"ok": True})
        if host == "vulnerability.circl.lu":
            return httpx.Response(200, json={"data": [], "metadata": {"count": 0}})
        if host == "euvdservices.enisa.europa.eu":
            return httpx.Response(200, json={"items": [], "total": 0})
        if path.endswith("deltaLog.json"):
            return httpx.Response(200, content=b"[]")
        if path.endswith("README.md"):
            return httpx.Response(200, content=self.poc)
        if path.endswith(".csv.gz"):
            return httpx.Response(200, content=self.epss)
        if host == "api.github.com" and path == "/rate_limit":
            return httpx.Response(200, json={"resources": {"core": {"remaining": 4999, "limit": 5000}}})
        if host == "api.github.com" and "/git/trees/" in path:
            return httpx.Response(200, json={"tree": []})
        if host == "api.github.com":
            return httpx.Response(200, json={"items": []} if "search" in path else [])
        if host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
        if path.endswith(("modules_metadata_base.json",)):
            return httpx.Response(200, json={})
        if path.endswith("files_exploits.csv"):
            return httpx.Response(200, content=b"id,file,description,date_published,codes\n")
        if path.endswith("cves.json"):
            return httpx.Response(200, content=b"")
        if "known_exploited" in path.lower() or "kev" in path.lower():
            return httpx.Response(200, content=self.kev)
        return httpx.Response(200, content=b"<rss version='2.0'><channel><title>x</title></channel></rss>")


class FakeSMTP:
    sent: ClassVar[list[Any]] = []

    def __init__(self, *_: Any, **__: Any) -> None:
        pass

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def starttls(self, **_: Any) -> None:
        pass

    def login(self, *_: Any) -> None:
        pass

    def noop(self) -> tuple[int, bytes]:
        return 250, b"ok"

    def send_message(self, msg: Any) -> None:
        FakeSMTP.sent.append(msg)


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch) -> Net:
    import smtplib

    import waldo.runner

    mocked = Net()
    monkeypatch.setattr(
        waldo.runner, "make_client", lambda: httpx.Client(transport=httpx.MockTransport(mocked))
    )
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent = []
    return mocked


def test_a_day_with_the_cli(config_dir: Path, tmp_path: Path, net: Net) -> None:
    data = tmp_path / "data"
    env = ENV | {
        "TELEGRAM_BOT_TOKEN": ENV.get("TELEGRAM_BOT_TOKEN", "1:x"),
        "UPTIME_KUMA_PUSH_URL": "https://kuma.example/api/push/T",
        "SMTP_HOST": "smtp.example.org", "SMTP_USER": "u", "SMTP_PASS": "p",
        "TG_TOPIC_EXPLOITS": "14", "TG_TOPIC_ENVIRONMENT": "16", "TG_TOPIC_SECURITY_RELEASES": "17",
        "TG_TOPIC_LEAKS": "18",
        "DISCORD_CHANNEL_EXPLOITS": "557",
        "DISCORD_CHANNEL_RELEASES": "556",
        "DISCORD_CHANNEL_ENVIRONMENT": "558",
    }  # fmt: skip

    def waldo(*args: str, ok: tuple[int, ...] = (0,)) -> str:
        res = cli.invoke(app, ["--config-dir", str(config_dir), "--data-dir", str(data), *args], env=env)
        if res.exception is not None and not isinstance(res.exception, SystemExit):
            raise res.exception
        assert res.exit_code in ok, f"waldo {' '.join(args)} → {res.exit_code}\n{res.output}"
        return res.output

    out = waldo("collect", "--force")
    assert "cisa-kev" in out and "ok" in out
    waldo("seed")
    assert "CVE-" in waldo("findings", "--origin", "all", "--limit", "5")
    with closing(sqlite3.connect(data / "waldo.db")) as db:
        fid, key, watch = db.execute(
            "SELECT id, threat_key, watch_id FROM findings WHERE level > 0 ORDER BY level DESC LIMIT 1"
        ).fetchone()
    assert key in waldo("explain", key)
    assert key in waldo("preview", key, "--watch", watch)
    waldo("preview", key, "--watch", watch, "--discord")
    waldo("notify", "--dry-run", "--history", "--limit", "3")
    waldo("digest")
    waldo("digest", "--discord")
    waldo("exploits")
    waldo("exploits", "--preview", key, ok=(0, 1))
    waldo("dashboard")
    waldo("report")
    waldo("overdue")
    waldo("suggest")
    waldo("check-sources")

    # act on a finding
    waldo("finding", "done", str(fid))
    waldo("finding", "undo", str(fid))
    waldo("finding", "snooze", str(fid))
    waldo("mute", watch)
    waldo("mute", watch, "--remove")

    # the watchlist: preview first, then --apply
    before = (config_dir / "watchlist.yaml").read_text()
    waldo("watch", "add", "grafana", "--name", "Grafana", "--vendor", "grafana", "--alias", r"\bgrafana\b")
    assert (config_dir / "watchlist.yaml").read_text() == before  # nothing written without --apply
    waldo(
        "watch",
        "add",
        "grafana",
        "--name",
        "Grafana",
        "--vendor",
        "grafana",
        "--alias",
        r"\bgrafana\b",
        "--apply",
    )
    assert "grafana" in (config_dir / "watchlist.yaml").read_text()
    waldo("watch", "off", "grafana", "--apply")
    waldo("watch", "on", "grafana", "--apply")
    waldo("watch", "set-version", "grafana", "11.0.0", "--apply")
    assert "grafana" in waldo("watch", "list")
    waldo("watch", "remove", "grafana", "--apply")
    assert "id: grafana" not in (config_dir / "watchlist.yaml").read_text()

    # leaks on a local folder (gitleaks may be missing: a clean message, not a traceback)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.env").write_text("API=example\n")
    waldo("leaks", "scan", str(repo), ok=(0, 1))
    waldo("leaks", "dismiss", "--mentions", ok=(0, 1))
    waldo("leaks", "reset", "github", "--yes", ok=(0, 1))

    # sending: every channel of the example, against the mocked servers
    waldo("test-notify")
    assert any(kind == "telegram" for kind, _ in net.sent) and any(kind == "discord" for kind, _ in net.sent)
    assert FakeSMTP.sent, "no mail"
    waldo("report", "--send", ok=(0, 1))  # the example has no weekly_report: a clear refusal
    waldo("backup", "--now")
    assert list((data / "backups").glob("*")) or list(data.glob("backups*")), "no backup written"

    # more of the everyday commands
    waldo("collect", "--dry-run", "--source", "cisa-kev", "--force")
    waldo("notify")
    waldo("digest", "--send")
    waldo("exploits", "--preview", key, "--discord", ok=(0, 1))
    waldo("leaks", "--all")
    waldo("leaks", "--files", ok=(0, 1, 2))
    waldo("config", "paths")
    waldo("telegram", "discover", ok=(0, 1))  # nothing seen yet: a hint, exit 1
    waldo("run", "--once")
    fresh = tmp_path / "fresh-config"
    res = cli.invoke(app, ["--config-dir", str(fresh), "config", "init"], env=env)
    assert res.exit_code == 0 and (fresh / "watchlist.yaml").exists(), res.output

    # replay the day that was just collected
    recorded = tmp_path / "day-2026-12-16.jsonl.gz"
    assert "wrote" in waldo("replay", "export", "--since", "48h", "--out", str(recorded))
    import gzip

    with gzip.open(recorded, "rt") as f:
        first = json.loads(f.readline())
    assert set(first) == {"known", "event"} and first["known"] is False
    assert "findings:" in waldo("replay", "run", str(recorded))


def test_service_lifecycle_runs_only_fixed_commands(
    config_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, net: Net
) -> None:
    import subprocess

    import waldo.service

    unit = tmp_path / "units" / "waldo.service"
    monkeypatch.setattr(waldo.service, "kind_for_platform", lambda: "systemd-user")
    monkeypatch.setattr(waldo.service, "unit_path", lambda kind: unit)
    monkeypatch.setattr(waldo.service, "current_executable", lambda: tmp_path / "bin" / "waldo")
    ran: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        ran.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="Active: active (running) since now", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "waldo").write_text("")
    env_file = tmp_path / ".env"
    env_file.write_text("")
    env_file.chmod(0o600)
    base = [
        "--config-dir",
        str(config_dir),
        "--data-dir",
        str(tmp_path / "data"),
        "--env-file",
        str(env_file),
    ]

    def waldo(*args: str, ok: tuple[int, ...] = (0,)) -> str:
        res = cli.invoke(app, [*base, *args], env=ENV)
        if res.exception is not None and not isinstance(res.exception, SystemExit):
            raise res.exception
        assert res.exit_code in ok, f"waldo {' '.join(args)} → {res.exit_code}\n{res.output}"
        return res.output

    assert "ExecStart=" in waldo("service", "show")
    assert "wrote" in waldo("service", "install", "--load")
    assert unit.exists() and ["systemctl", "--user", "daemon-reload"] in ran
    assert "up to date" in waldo("service", "install")
    waldo("service", "status")
    waldo("service", "restart")
    assert "stays off after a reboot" in waldo("service", "stop")
    assert ["systemctl", "--user", "disable", "--now", "waldo.service"] in ran
    waldo("service", "start")
    assert ["systemctl", "--user", "enable", "--now", "waldo.service"] in ran
    waldo("service", "uninstall", "--unload")
    assert all(cmd[0] in ("systemctl", "loginctl", "journalctl") for cmd in ran), ran

    # the config moved: restart refuses, install --load fixes it (ADR-059)
    waldo("service", "install")
    moved = tmp_path / "moved"
    moved.mkdir()
    for f in config_dir.iterdir():
        (moved / f.name).write_text(f.read_text())
    res = cli.invoke(app, ["--config-dir", str(moved), *base[2:], "service", "restart"], env=ENV)
    assert res.exit_code == 1 and "out of date" in res.output


def test_fleet_commands_and_doctor_online(config_dir: Path, tmp_path: Path, net: Net) -> None:
    data = tmp_path / "data"
    rules = config_dir / "rules.yaml"
    rules.write_text(rules.read_text() + "\nfleet:\n  channels: [tg-security:environment]\n")
    sources = config_dir / "sources.yaml"
    text = sources.read_text()
    text = text.replace("    active: false\n    group: Fleet", "    active: true\n    group: Fleet")
    text = text.replace("    ca_file: /etc/waldo/wazuh-root-ca.pem", "    verify_tls: false")
    sources.write_text(text)
    env = ENV | {
        "TG_TOPIC_ENVIRONMENT": "16",
        "TG_TOPIC_EXPLOITS": "14",
        "WAZUH_INDEXER_USER": "u",
        "WAZUH_INDEXER_PASSWORD": "p",
    }

    def waldo(*args: str, ok: tuple[int, ...] = (0,)) -> str:
        res = cli.invoke(app, ["--config-dir", str(config_dir), "--data-dir", str(data), *args], env=env)
        if res.exception is not None and not isinstance(res.exception, SystemExit):
            raise res.exception
        assert res.exit_code in ok, f"waldo {' '.join(args)} → {res.exit_code}\n{res.output}"
        return res.output

    waldo("collect", "--force", ok=(0, 1))  # the mocked indexer answers nonsense: wazuh fails, cleanly
    kev = json.loads((FIX / "kev" / "catalog.json").read_text())["vulnerabilities"][0]["cveID"]
    with closing(sqlite3.connect(data / "waldo.db")) as db:
        for host in ("web-1", "web-2"):
            db.execute(
                "INSERT INTO fleet_vulns (agent_id, agent_name, os, cve, package, version, score, fixed_in,"
                " detected_at) VALUES (?, ?, 'Ubuntu 22.04', ?, 'libexample', '1.0', 9.8, '1.1',"
                " '2026-12-10')",
                (host, host, kev),
            )
        db.execute(
            "INSERT INTO meta (key, value) VALUES ('fleet.stats', ?)",
            (
                json.dumps(
                    {"agents": 2, "cves": 1, "detections": 2, "kernels_known": 1, "inactive_kernel": 0}
                ),
            ),
        )
        db.execute(
            "INSERT OR REPLACE INTO sources_state (source_id, last_ok_at, last_attempt_at)"
            " VALUES ('wazuh', ?, ?)",
            ("2026-12-16T06:00:00+00:00", "2026-12-16T06:00:00+00:00"),
        )
        db.commit()
    shown = waldo("fleet", "show")
    assert kev in shown and "2 hosts" in shown
    waldo("fleet", "suggest")
    waldo("fleet", "versions")
    waldo("fleet", "digest")
    waldo("fleet", "digest", "--weekly")
    waldo("fleet", "digest", "--send", ok=(0, 1))
    waldo("overdue", "--fleet")
    waldo("fleet", "probe", ok=(0, 1))
    waldo("releases", ok=(0, 1))
    waldo("releases", "--check", ok=(0, 1))
    waldo("exposure", ok=(0, 1))
    waldo("sbom", ok=(0, 1))
    out = waldo("doctor", ok=(0, 1))
    assert "telegram tg-security" in out and "discord discord-critical" in out
    waldo("telegram", "commands", "--apply")
    assert any(b and "commands" in b for kind, b in net.sent if kind == "telegram")
