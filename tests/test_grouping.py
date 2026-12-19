"""Grouped instant messages and the old-KEV cap (ADR-033)."""

from __future__ import annotations

from dataclasses import replace
from datetime import date
from pathlib import Path

from waldo.config.loader import load_config
from waldo.core.models import Level
from waldo.notify.message import Link, Message
from waldo.notify.outbox import _units
from waldo.notify.render import discord_group_payload, telegram_group_payload
from waldo.score import evaluate


def bundle(config_dir: Path):  # type: ignore[no-untyped-def]
    result = load_config(config_dir, env={})
    assert result.bundle is not None, result.issues
    return result.bundle


def row(
    i: int, level: int, watch: str = "veeam", notified: int | None = None, ref: str = "tg-security:critical"
):  # type: ignore[no-untyped-def]
    return {"id": i, "level": level, "watch_id": watch, "notified_level": notified, "channel_ref": ref}


def test_units_group_one_item_and_level(config_dir: Path) -> None:
    cfg = bundle(config_dir)
    rows = [row(i, Level.HIGH, "veeam") for i in range(1, 6)]  # five HIGH Veeam: one message
    rows += [row(10, Level.HIGH, "fortinet"), row(11, Level.HIGH, "fortinet")]  # two: stay single
    rows += [row(20 + i, Level.CRITICAL, "veeam") for i in range(4)]  # CRITICAL: never grouped
    rows += [row(30 + i, Level.HIGH, "vmware", notified=Level.MEDIUM) for i in range(4)]  # escalations: alone
    units = _units(rows, cfg)  # type: ignore[arg-type]
    sizes = sorted(len(u) for u in units)
    assert sizes == [1] * 10 + [5]
    assert all(len(u) == 1 for u in units if u[0]["level"] == Level.CRITICAL)
    assert [len(u) for u in units][:4] == [1, 1, 1, 1]  # CRITICAL first
    other_channel = [row(40 + i, Level.HIGH, "veeam", ref="discord-critical") for i in range(5)]
    assert sorted(len(u) for u in _units(rows[:5] + other_channel, cfg)) == [5, 5]  # per channel  # type: ignore[arg-type]


def msg(n: int, cvss: str, **kw: object) -> Message:
    base = Message(finding_id=n, key=f"CVE-2026-10{n:04d}", level=Level.HIGH, title=f"Veeam flaw number {n}",
                   watch_id="veeam", watch_name="Veeam Backup and Replication", cvss=cvss,
                   patch_by=date(2026, 12, 10), tags=["business-critical"])  # fmt: skip
    return replace(base, **kw)  # type: ignore[arg-type]


def test_group_layout() -> None:
    msgs = [msg(i, f"{6 + i * 0.5:.1f}") for i in range(1, 5)]
    msgs.append(msg(9, "5.0", exploit="poc", primary=Link("Advisory", "https://veeam.example/kb?x=1&y=2")))
    msgs.append(msg(10, "9.0", novelty="updated"))
    text = telegram_group_payload(msgs, today=date(2026, 12, 6))["text"]
    lines = text.splitlines()
    assert lines[0] == "🔴 <b>HIGH | Veeam Backup and Replication</b>"
    assert lines[1] == "<b>5 new CVEs, 1 updated records</b>"
    assert "⏰ <b>Patch by:</b> Thu 10 Dec | in 4 days" in text
    assert "🎯 <b>Priority:</b> business-critical" in text
    items = [ln for ln in lines if ln.startswith("• ")]
    assert "🧪 Public PoC" in items[0]  # exploited first
    assert 'href="https://veeam.example/kb?x=1&amp;y=2"' in items[0]
    assert "CVSS 9.0" in items[1]  # then the highest CVSS
    embed = discord_group_payload(msgs, username="Waldo", today=date(2026, 12, 6))["embeds"][0]
    assert embed["author"]["name"] == "🔴 HIGH | Veeam Backup and Replication"
    assert embed["title"] == "5 new CVEs, 1 updated records"


def test_group_counts_the_rest() -> None:
    msgs = [msg(i, "7.0") for i in range(1, 21)]
    text = telegram_group_payload(msgs)["text"]
    assert sum(1 for ln in text.splitlines() if ln.startswith("• CVE") or ln.startswith("• <a")) == 15
    assert "• +5 more: waldo findings" in text


def test_old_kev_entry_is_capped_at_high(config_dir: Path) -> None:
    cfg = bundle(config_dir)
    rules, mods = cfg.rules.security, cfg.rules.modifiers
    base = {**cfg.rules.thresholds, "matched": True, "kev": True, "exploited_text": False, "attacked": False,
            "exploit_maturity": "exploited", "epss": 0.9, "cvss": 7.8, "hot": False, "dependency": False,
            "bundled": False, "version_verdict": "unknown", "criticality": "normal", "exposure": "internal",
            "kind": "vuln"}  # fmt: skip
    old = evaluate(rules, mods, {**base, "age_days": 2600, "kev_age_days": 1500})  # CVE-2019-2215
    assert old.level == Level.HIGH and any("in KEV for a long time" in r for r in old.reasons)
    fresh_kev = evaluate(rules, mods, {**base, "age_days": 2600, "kev_age_days": 3})  # CISA added it now
    assert fresh_kev.level == Level.CRITICAL
    new_cve = evaluate(rules, mods, {**base, "age_days": 10, "kev_age_days": 60})
    assert new_cve.level == Level.CRITICAL
