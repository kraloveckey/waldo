"""Two audiences: the world's news everywhere, your environment only where it is private (ADR-055)."""

from __future__ import annotations

import dataclasses
from datetime import date
from pathlib import Path

import pytest

from conftest import replace_in
from test_notify import ENV
from waldo.audience import environment, is_private, private_refs, split
from waldo.config.loader import ConfigBundle, load_config
from waldo.reports import Week, report_text


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    replace_in(config_dir / "rules.yaml", "escalation:\n",
               "environment_channels: [tg-security:environment, discord-environment]\n"
               "exposure:\n  domains: [example.com]\n  channels: [tg-security:leaks]\n"
               "\nescalation:\n")  # fmt: skip
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def test_private_destinations(bundle: ConfigBundle) -> None:
    assert split(bundle)
    assert {"tg-security:environment", "discord-environment", "tg-security:leaks"} <= private_refs(bundle)
    assert is_private(bundle, "tg-security:environment") and is_private(bundle, "discord-environment")
    assert not is_private(bundle, "tg-security:critical") and not is_private(bundle, "discord-critical")
    assert environment(bundle, ["tg-security:critical", "discord-critical"]) == [
        "tg-security:environment",
        "discord-environment",
    ]
    assert environment(bundle, ["tg-security:critical", "discord-environment"]) == ["discord-environment"]


def test_one_audience_without_environment_channels(config_dir: Path) -> None:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None
    assert not split(result.bundle) and is_private(result.bundle, "tg-security:critical")


def test_the_weekly_report_keeps_the_environment_private() -> None:
    week = Week(since=date(2026, 12, 8), found={}, done=0, overdue=[], failing=[], sources=20,
                fleet_overdue=3, exposure=(10, 8, 12, 70), releases=[])  # fmt: skip
    mine, general = (
        report_text(week, date(2026, 12, 15)),
        report_text(week, date(2026, 12, 15), private=False),
    )
    assert "Overdue on the fleet" in mine and "Internet-facing" in mine
    assert "Overdue on the fleet" not in general and "Internet-facing" not in general
    assert dataclasses.is_dataclass(week)
