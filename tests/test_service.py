"""Background service files (ADR-032) and the rotating log file."""

from __future__ import annotations

import plistlib
from pathlib import Path

import pytest

from waldo.logs import RotatingFile
from waldo.service import Spec, kind_for_platform, render_launchd, render_systemd_user, unit_path

MAC = Spec(
    executable=Path("/Users/alex/src/waldo/.venv/bin/waldo"),
    config_dir=Path("/Users/alex/src/waldo/config"),
    data_dir=Path("/Users/alex/Library/Application Support/waldo"),
    env_file=Path("/Users/alex/src/waldo/.env"),
    log_dir=Path("/Users/alex/Library/Logs/waldo"),
)


def test_launchd_plist_from_real_paths() -> None:
    plist = plistlib.loads(render_launchd(MAC).encode())
    assert plist["Label"] == "com.waldo.agent"
    args = plist["ProgramArguments"]
    assert args[0] == "/Users/alex/src/waldo/.venv/bin/waldo" and args[-1] == "run"
    # a path with a space stays one argument; launchd needs no quoting
    assert args[args.index("--data-dir") + 1] == "/Users/alex/Library/Application Support/waldo"
    assert args[args.index("--env-file") + 1] == "/Users/alex/src/waldo/.env"
    assert args[args.index("--log-file") + 1] == "/Users/alex/Library/Logs/waldo/waldo.log"
    assert plist["KeepAlive"] == {"SuccessfulExit": False} and plist["RunAtLoad"] is True
    assert plist["Umask"] == 0o077


def test_systemd_user_unit_quotes_paths() -> None:
    spec = Spec(Path("/home/kali/waldo/.venv/bin/waldo"), Path("/home/kali/my config"),
                Path("/home/kali/.local/share/waldo"), Path("/home/kali/waldo/.env"),
                Path("/home/kali/.local/state/waldo"))  # fmt: skip
    unit = render_systemd_user(spec)
    start = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
    assert '--config-dir "/home/kali/my config"' in start and start.endswith("--log-format json run")
    assert "--log-file" not in start  # journald collects the output
    pre = next(line for line in unit.splitlines() if line.startswith("ExecStartPre="))
    assert pre.endswith("--env-file /home/kali/waldo/.env config validate")
    assert "RestartPreventExitStatus=3" in unit and "WantedBy=default.target" in unit
    odd = render_systemd_user(
        Spec(Path("/opt/w%x/waldo"), spec.config_dir, spec.data_dir, None, spec.log_dir)
    )
    assert "/opt/w%%x/waldo" in odd  # systemd would expand %x


def test_platform_and_locations() -> None:
    assert kind_for_platform("Darwin") == "launchd" and kind_for_platform("Linux") == "systemd-user"
    with pytest.raises(RuntimeError, match="Docker"):
        kind_for_platform("Windows")
    home = Path("/home/u")
    assert unit_path("systemd-user", home) == home / ".config/systemd/user/waldo.service"
    assert unit_path("launchd", home) == home / "Library/LaunchAgents/com.waldo.agent.plist"


def test_rotating_log_file(tmp_path: Path) -> None:
    log = RotatingFile(tmp_path / "logs" / "waldo.log", max_bytes=100, keep=3)
    for i in range(30):
        log.write(f"line {i:02d} " + "x" * 20 + "\n")
    log.flush()
    files = sorted(p.name for p in (tmp_path / "logs").iterdir())
    assert files == ["waldo.log", "waldo.log.1", "waldo.log.2", "waldo.log.3"]  # older ones dropped
    assert all(p.stat().st_size <= 100 for p in (tmp_path / "logs").iterdir())
    assert "line 29" in (tmp_path / "logs" / "waldo.log").read_text()
    assert ((tmp_path / "logs" / "waldo.log").stat().st_mode & 0o777) == 0o600


def test_cli_service_show(config_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from waldo import service
    from waldo.cli import app

    monkeypatch.setattr(service, "kind_for_platform", lambda system=None: "systemd-user")
    monkeypatch.setattr(service, "current_executable", lambda: Path("/opt/waldo/bin/waldo"))
    env = tmp_path / "w.env"
    env.write_text("X=1\n")
    env.chmod(0o600)
    res = CliRunner().invoke(app, ["--config-dir", str(config_dir), "--data-dir", str(tmp_path / "d"),
                                   "--env-file", str(env), "service", "show"])  # fmt: skip
    assert res.exit_code == 0, res.output
    assert "ExecStart=/opt/waldo/bin/waldo --config-dir" in res.output
    assert f"--env-file {env.resolve()}" in res.output


def test_json_log_keeps_the_traceback_without_secrets(tmp_path: Path) -> None:
    import json as _json

    from waldo.logs import get_logger, setup_logging

    path = tmp_path / "w.log"
    setup_logging("json", 20, path)
    try:
        raise RuntimeError("POST https://api.telegram.org/bot123:SECRET/sendMessage failed")
    except RuntimeError:
        get_logger().exception("cycle failed")
    record = _json.loads(path.read_text().splitlines()[-1])
    assert "Traceback" in record["exception"] and "RuntimeError" in record["exception"]
    assert "SECRET" not in record["exception"] and "bot***" in record["exception"]
    setup_logging()


def test_drift_after_the_config_moved(tmp_path: Path) -> None:
    from waldo.service import drift, installed_args

    old = Spec(MAC.executable, Path("/Users/alex/src/waldo/config"), MAC.data_dir, MAC.env_file, MAC.log_dir)
    plist = tmp_path / "com.waldo.agent.plist"
    plist.write_text(render_launchd(old))
    args = installed_args("launchd", plist)
    assert args is not None and args[-1] == "run"
    moved = Spec(MAC.executable, Path("/Users/alex/.config/waldo"), MAC.data_dir,
                 Path("/Users/alex/.config/waldo/.env"), MAC.log_dir)  # fmt: skip
    found = drift(args, moved)
    old_cfg, new_cfg = "/Users/alex/src/waldo/config", "/Users/alex/.config/waldo"
    assert f"config folder: the service uses {old_cfg}, this command {new_cfg}" in found
    assert any(x.startswith("env file: the service uses /Users/alex/src/waldo/.env") for x in found)
    assert not any(x.startswith(("executable: the service", "data folder: the service")) for x in found)
    # same paths, but the folder is gone
    assert f"config folder: {old_cfg} does not exist" in drift(args, old)


def test_drift_in_a_systemd_unit(tmp_path: Path) -> None:
    from waldo.doctor import check_service_file
    from waldo.service import drift, installed_args

    cfg, data, env, exe = (tmp_path / n for n in ("my config", "data", ".env", "waldo"))
    for p in (cfg, data):
        p.mkdir()
    env.write_text("")
    exe.write_text("")
    spec = Spec(exe, cfg, data, env, tmp_path)
    unit = tmp_path / "waldo.service"
    unit.write_text(render_systemd_user(spec))
    args = installed_args("systemd-user", unit)
    assert args is not None and drift(args, spec) == []
    assert check_service_file([])[0].status == "ok" and check_service_file(None) == []
    bad = check_service_file(["config folder: x"])
    assert [c.status for c in bad] == ["fail", "fail"] and "install --load" in bad[-1].text
    assert installed_args("systemd-user", tmp_path / "missing.service") is None
