"""Sources behind a tunnel or a VPN (ADR-057)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from waldo.config.schema import Source
from waldo.doctor import _unreachable
from waldo.fleet import stale_note
from waldo.store import connect, migrate

WAZUH = {"id": "wazuh", "type": "wazuh", "tier": "A", "kind": "fleet", "role": "fleet",
         "urls": ["https://127.0.0.1:9200"]}  # fmt: skip


def test_wazuh_is_intermittent_by_default() -> None:
    wazuh = Source.model_validate(WAZUH)
    kev = Source.model_validate({"id": "kev", "type": "kev", "tier": "A", "kind": "vuln",
                                 "urls": ["https://example.com/kev.json"]})  # fmt: skip
    assert wazuh.is_intermittent and not kev.is_intermittent
    assert kev.model_copy(update={"intermittent": True}).is_intermittent


def test_a_down_tunnel_warns_with_the_age_of_the_data(tmp_path: Path) -> None:
    conn = connect(tmp_path / "i.db")
    migrate(conn)
    wazuh = Source.model_validate(WAZUH)
    assert _unreachable(conn, wazuh, "wazuh", "down").status == "warn"
    old = (datetime.now(UTC) - timedelta(hours=30)).isoformat()
    conn.execute("INSERT INTO sources_state (source_id, last_ok_at) VALUES ('wazuh', ?)", (old,))
    check = _unreachable(conn, wazuh, "wazuh", "down")
    assert check.status == "warn" and "last data 30 h ago" in check.text
    conn.execute(
        "UPDATE sources_state SET last_ok_at = ?", ((datetime.now(UTC) - timedelta(days=8)).isoformat(),)
    )
    assert _unreachable(conn, wazuh, "wazuh", "down").status == "fail"


def test_stale_note() -> None:
    now = datetime(2026, 12, 15, 12, tzinfo=UTC)
    assert stale_note(now - timedelta(hours=5), now) == ""
    assert stale_note(now - timedelta(days=2), now) == " (Wazuh data from 13 Dec)"
