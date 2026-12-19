"""Pause on battery (ADR-060) and a service that keeps exiting (ADR-059)."""

from __future__ import annotations

import threading
from datetime import timedelta
from pathlib import Path

import pytest

from waldo import power
from waldo.doctor import check_service, service_state

PMSET_AC = (
    "Now drawing from 'AC Power'\n -InternalBattery-0 (id=123)\t100%; charged; 0:00 remaining present: true\n"
)
PMSET_BATTERY = (
    "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123)\t80%; discharging; 5:10 remaining\n"
)

LAUNCHD_LOOP = """gui/501/com.waldo.agent = {
\tactive count = 0
\tpath = /Users/alex/Library/LaunchAgents/com.waldo.agent.plist
\ttype = LaunchAgent
\tstate = spawn scheduled
\truns = 280
\tlast exit code = 2
\tendpoints = {
\t\t"com.apple.x" = {
\t\t\tstate = active
\t\t}
\t}
}
"""
LAUNCHD_RUNNING = (
    "gui/501/com.waldo.agent = {\n\tstate = running\n\truns = 1\n\tpid = 4242\n"
    "\tlast exit code = (never exited)\n}\n"
)
SYSTEMD_LOOP = (
    "● waldo.service - Waldo\n     Loaded: loaded (/home/u/.config/systemd/user/waldo.service; enabled)\n"
    "     Active: activating (auto-restart) (Result: exit-code) since Tue\n"
    "    Process: 12 ExecStart=/x/waldo run (code=exited, status=2)\n"
)


def test_pmset() -> None:
    assert power.parse_pmset(PMSET_AC) is False
    assert power.parse_pmset(PMSET_BATTERY) is True
    assert power.parse_pmset("") is None and power.parse_pmset("Now drawing from 'UPS Power'") is None


def _supply(root: Path, name: str, kind: str, online: str | None = None) -> None:
    (root / name).mkdir(parents=True)
    (root / name / "type").write_text(kind + "\n")
    if online is not None:
        (root / name / "online").write_text(online + "\n")


def test_linux_power_supply(tmp_path: Path) -> None:
    assert power.linux_on_battery(tmp_path / "missing") is None
    desktop = tmp_path / "desktop"
    _supply(desktop, "AC", "Mains", "1")
    assert power.linux_on_battery(desktop) is None  # no battery: never pause
    laptop = tmp_path / "laptop"
    _supply(laptop, "BAT0", "Battery")
    _supply(laptop, "AC", "Mains", "0")
    assert power.linux_on_battery(laptop) is True
    (laptop / "AC" / "online").write_text("1\n")
    assert power.linux_on_battery(laptop) is False


def test_service_state() -> None:
    assert service_state("launchd", LAUNCHD_LOOP) == ("spawn scheduled", 2)  # not the endpoint's "active"
    assert service_state("launchd", LAUNCHD_RUNNING) == ("running", None)
    assert service_state("systemd-user", SYSTEMD_LOOP) == ("activating (auto-restart)", 2)


def test_check_service_sees_a_restart_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("waldo.service.kind_for_platform", lambda: "launchd")
    loop = check_service(lambda _cmd: (0, LAUNCHD_LOOP))
    assert loop[0].status == "fail" and "exits with code 2" in loop[0].text
    assert check_service(lambda _cmd: (0, LAUNCHD_RUNNING))[0].text == "the service is running"
    assert check_service(lambda _cmd: (113, ""))[0].status == "warn"
    monkeypatch.setattr("waldo.service.kind_for_platform", lambda: "systemd-user")
    assert check_service(lambda _cmd: (3, SYSTEMD_LOOP))[0].status == "fail"


class _Rules:
    class power:  # noqa: N801
        pause_on_battery = True


class _Config:
    rules = _Rules()


def test_runner_waits_on_battery_and_beats_once(monkeypatch: pytest.MonkeyPatch) -> None:
    from waldo.runner import Runner

    states = iter([True, True, True, False])
    monkeypatch.setattr(power, "on_battery", lambda: next(states))
    runner = Runner.__new__(Runner)
    runner.config = _Config()  # type: ignore[assignment]
    runner._stop = threading.Event()
    runner.paused = threading.Event()
    beats: list[tuple[str, str]] = []
    runner._heartbeat = lambda status, message: beats.append((status, message))  # type: ignore[method-assign]
    monkeypatch.setattr(runner._stop, "wait", lambda _s: False)
    assert runner._battery_pause(timedelta(minutes=5)) is False
    assert beats == [("up", "paused: on battery")] and not runner.paused.is_set()
