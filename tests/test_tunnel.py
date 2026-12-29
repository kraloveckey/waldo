"""The on-demand SSH tunnel for the Wazuh source (ADR-061) and service stop / start."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from waldo import tunnel
from waldo.config.schema import Source
from waldo.service import start_commands, stop_commands
from waldo.sources.http import FetchError


def _wazuh(**kw: object) -> Source:
    return Source.model_validate({
        "id": "wazuh", "type": "wazuh", "tier": "A", "kind": "fleet", "role": "fleet",
        "urls": ["https://127.0.0.1:9200"], **kw,
    })  # fmt: skip


def test_schema() -> None:
    assert _wazuh(tunnel={"ssh_host": "wazuh-tunnel"}).tunnel is not None
    with pytest.raises(ValueError, match="local end"):
        _wazuh(urls=["https://wazuh.example.org:9200"], tunnel={"ssh_host": "wazuh-tunnel"})
    with pytest.raises(ValueError):
        _wazuh(tunnel={"ssh_host": "-oProxyCommand=evil"})
    with pytest.raises(ValueError):
        _wazuh(tunnel={"ssh_host": "h", "remote": "x; rm"})


def test_command_is_fixed() -> None:
    cmd = tunnel.ssh_command("wazuh-tunnel", 9200, "127.0.0.1:9200")
    assert cmd[0] == "ssh" and cmd[-1] == "wazuh-tunnel" and "BatchMode=yes" in cmd
    assert cmd[cmd.index("-L") + 1] == "127.0.0.1:9200:127.0.0.1:9200"
    with pytest.raises(ValueError):
        tunnel.ssh_command("-oProxyCommand=x", 9200, "127.0.0.1:9200")


def test_another_ssh_config_for_a_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WALDO_SSH_CONFIG", raising=False)
    assert "-F" not in tunnel.ssh_command("wazuh-tunnel", 9200, "127.0.0.1:9200")
    monkeypatch.setenv("WALDO_SSH_CONFIG", "/ssh/config")
    cmd = tunnel.ssh_command("wazuh-tunnel", 9200, "127.0.0.1:9200")
    assert cmd[:3] == ["ssh", "-F", "/ssh/config"] and cmd[-1] == "wazuh-tunnel"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_existing_tunnel_is_used_and_left_alone() -> None:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        with tunnel.ssh_tunnel("wazuh-tunnel", port, "127.0.0.1:9200") as opened:
            assert opened is False


def test_failed_ssh_is_a_fetch_error(monkeypatch: pytest.MonkeyPatch) -> None:
    script = "import sys; sys.stderr.write('Permission denied (publickey).'); sys.exit(255)"
    monkeypatch.setattr(tunnel, "ssh_command", lambda *_a: [sys.executable, "-c", script])
    with (
        pytest.raises(FetchError, match=r"exit 255\): Permission denied"),
        tunnel.ssh_tunnel("wazuh-tunnel", _free_port(), "127.0.0.1:9200"),
    ):
        pass


def test_tunnel_opens_and_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    port = _free_port()
    listener = (
        "import socket, time; s = socket.socket(); "
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
        f"s.bind(('127.0.0.1', {port})); s.listen(); time.sleep(60)"
    )
    monkeypatch.setattr(tunnel, "ssh_command", lambda *_a: [sys.executable, "-c", listener])
    with tunnel.ssh_tunnel("wazuh-tunnel", port, "127.0.0.1:9200", ready_s=10) as opened:
        assert opened is True and tunnel.port_open(port)
    assert not tunnel.port_open(port)  # the process is gone


def test_stop_keeps_it_off_and_start_turns_it_on() -> None:
    stop = stop_commands("launchd")
    assert stop[0][:2] == ["launchctl", "bootout"] and stop[1][:2] == ["launchctl", "disable"]
    start = start_commands("launchd", Path("/Users/alex/Library/LaunchAgents/com.waldo.agent.plist"))
    assert start[0][:2] == ["launchctl", "enable"] and start[1][:2] == ["launchctl", "bootstrap"]
    assert stop_commands("systemd-user") == [["systemctl", "--user", "disable", "--now", "waldo.service"]]
