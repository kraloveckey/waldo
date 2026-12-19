"""waldo demo: made-up example messages for screenshots (ADR-076)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from test_notify import ENV
from waldo.config.loader import load_config
from waldo.demo import digest, finding, fleet_alert, patch_tuesday, targets
from waldo.notify.digest import email_text, telegram_parts
from waldo.notify.render import telegram_payload

TODAY = date(2026, 12, 18)


def test_demo_content_is_made_up() -> None:
    texts = [telegram_payload(finding(TODAY))["text"], *telegram_parts(digest(TODAY), TODAY),
             email_text(digest(TODAY), TODAY), fleet_alert(), patch_tuesday(TODAY)]  # fmt: skip
    joined = "\n".join(str(t) for t in texts)
    assert "CVE-2099-0101" in joined and "Acme Gateway" in joined and "Patch Tuesday" in joined
    assert "CVE-2026" not in joined and "CVE-2025" not in joined  # nothing real


def test_each_kind_goes_where_it_would(config_dir: Path) -> None:
    bundle = load_config(config_dir, env=ENV).bundle
    assert bundle is not None
    got = {(t.kind, t.ref) for t in targets(bundle)}
    assert ("finding", "tg-security:critical") in got and ("digest", "tg-security:digest") in got
    assert ("finding", "discord-critical") in got and ("fleet", "discord-environment") in got
    assert ("patch", "discord-security-releases") in got


def test_demo_dashboard_is_made_up() -> None:
    from datetime import UTC, datetime

    from waldo.demo import dashboard

    page = dashboard(datetime(2026, 12, 18, 9, 0, tzinfo=UTC))
    assert "Security status" in page and "CVE-2099-0101" in page and "CVE-2026" not in page
