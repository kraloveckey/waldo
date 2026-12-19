"""Every CLI command: its help parses, and the read-only ones run on an empty store without a traceback.

The `watch list` crash on a missing criticality was found by hand; this catches that class of bug
(an unexpected None, a renamed column, an import error in one command) before a release.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import typer.main
from typer.testing import CliRunner

from test_notify import ENV
from waldo.cli import app

cli = CliRunner()


def _commands() -> list[list[str]]:
    out: list[list[str]] = []

    def walk(command: object, path: list[str]) -> None:
        subs = getattr(command, "commands", None)
        if subs:
            for name, sub in subs.items():
                walk(sub, [*path, name])
        else:
            out.append(path)

    walk(typer.main.get_command(app), [])
    return out


@pytest.mark.parametrize("path", _commands(), ids=lambda p: " ".join(p))
def test_help(path: list[str]) -> None:
    res = cli.invoke(app, [*path, "--help"])
    assert res.exit_code == 0, res.output


READ_ONLY = [
    ["version"],
    ["check-sources"],
    ["findings"],
    ["explain", "CVE-2026-1234"],
    ["exploits"],
    ["doctor", "--offline"],
    ["overdue"],
    ["overdue", "--fleet"],
    ["suggest"],
    ["report"],
    ["config", "validate"],
    ["config", "paths"],
    ["service", "show"],
    ["service", "status"],
    ["telegram", "commands"],
    ["fleet", "show"],
    ["fleet", "suggest"],
    ["fleet", "versions"],
    ["watch", "list"],
    ["leaks"],
    ["leaks", "--all"],
    ["dashboard"],
]


@pytest.mark.parametrize("args", READ_ONLY, ids=lambda a: " ".join(a))
def test_read_only_commands_run(config_dir: Path, tmp_path: Path, args: list[str]) -> None:
    base = ["--config-dir", str(config_dir), "--data-dir", str(tmp_path / "data")]
    res = cli.invoke(app, [*base, *args], env=ENV)
    assert res.exit_code in (0, 1), res.output
    if res.exception is not None:
        assert isinstance(res.exception, SystemExit), f"{type(res.exception).__name__}: {res.exception}"


def test_plain_waldo_shows_the_commands(config_dir: Path) -> None:
    for args in ([], ["--config-dir", str(config_dir)]):
        res = cli.invoke(app, args, env=ENV)
        assert res.exit_code == 0, res.output
        assert "Usage:" in res.output and "doctor" in res.output
