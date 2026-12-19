"""EPSS enrichment (ADR-028): the daily file, scores on threats, re-scoring and the first load as seed."""

from __future__ import annotations

import gzip
import sqlite3
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from test_pipeline import NOW, cve_event, store
from waldo.collect import collect
from waldo.config.loader import ConfigBundle, load_config
from waldo.core.models import CvssScore
from waldo.epss import take_rescore
from waldo.pipeline import process
from waldo.sources import SourceParseError
from waldo.sources.epss import parse
from waldo.store import connect, migrate

FIXTURE = Path(__file__).parent / "fixtures" / "epss" / "epss_scores-current.csv.gz"
ENV = {
    "TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "-1", "DISCORD_BOT_TOKEN": "bot-secret",
    "DISCORD_CHANNEL_CRITICAL": "555", "DISCORD_CHANNEL_RELEASES": "556", "DISCORD_CHANNEL_EXPLOITS": "557",
}  # fmt: skip


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    migrate(c)
    yield c
    c.close()


@pytest.fixture
def bundle(config_dir: Path) -> ConfigBundle:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.errors
    return result.bundle


def epss_file(changes: dict[str, tuple[float, float]]) -> bytes:
    text = gzip.decompress(FIXTURE.read_bytes()).decode()
    lines = [ln for ln in text.splitlines() if ln.split(",")[0] not in changes]
    lines += [f"{cve},{e},{p}" for cve, (e, p) in changes.items()]
    return gzip.compress(("\n".join(lines) + "\n").encode())


def run_epss(conn: sqlite3.Connection, bundle: ConfigBundle, body: bytes, when=NOW) -> None:  # type: ignore[no-untyped-def]
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, content=body)))
    runs = collect(conn, client, bundle, only={"epss"}, force=True, now=when)
    assert runs[0].status == "ok", runs[0].error


def test_parse_daily_file() -> None:
    scores, about = parse(FIXTURE.read_bytes())
    assert len(scores) >= 1000
    assert scores["CVE-2026-0020"] == (0.42, 0.97)
    assert about == "model v2025.03.14, scores of 2026-11-27"


def test_parse_refuses_the_api_and_short_files() -> None:
    with pytest.raises(SourceParseError, match=r"epss_scores-current\.csv\.gz"):
        parse(b'{"status": "OK", "data": []}')
    with pytest.raises(SourceParseError, match="only 1 scores"):
        parse(b"cve,epss,percentile\nCVE-2026-0001,0.1,0.5\n")


def level_of(conn: sqlite3.Connection, key: str) -> tuple[int, str] | None:
    row = conn.execute("SELECT level, origin FROM findings WHERE threat_key = ?", (key,)).fetchone()
    return (row[0], row[1]) if row else None


def test_first_load_is_history_then_changes_rescore_live(
    conn: sqlite3.Connection, bundle: ConfigBundle
) -> None:
    process(conn, bundle, now=NOW)  # seed the database
    cvss = [CvssScore(source="cna", version="3.1", score=5.0)]
    store(conn, cve_event("CVE-2026-0020", "Fortinet", "FortiOS", cvss=cvss))
    store(conn, cve_event("CVE-2026-0021", "Fortinet", "FortiOS", cvss=cvss))
    process(conn, bundle, now=NOW)
    before = level_of(conn, "CVE-2026-0020")

    # first EPSS load: CVE-2026-0020 has 42% – the rule raises it, but as history (seed)
    run_epss(conn, bundle, FIXTURE.read_bytes())
    threat = conn.execute("SELECT epss, epss_percentile FROM threats WHERE key = 'CVE-2026-0020'").fetchone()
    assert (threat[0], threat[1]) == (0.42, 0.97)
    assert "CVE-2026-0020" in take_rescore(conn)
    result = process(conn, bundle, now=NOW)
    assert take_rescore(conn) == set()  # cleared
    after = level_of(conn, "CVE-2026-0020")
    assert after is not None and before is not None and after[0] > before[0]

    # next day: CVE-2026-0021 jumps to 30% – a live change
    later = NOW + timedelta(days=1)
    run_epss(conn, bundle, epss_file({"CVE-2026-0021": (0.30, 0.95)}), when=later)
    result = process(conn, bundle, now=later)
    assert result.origin == "live"
    assert conn.execute("SELECT epss FROM threats WHERE key = 'CVE-2026-0021'").fetchone()[0] == 0.30
    raised = level_of(conn, "CVE-2026-0021")
    assert raised is not None and raised[0] > before[0]


def test_small_moves_do_not_rescore(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    store(conn, cve_event("CVE-2026-0020", "Fortinet", "FortiOS"))
    process(conn, bundle, now=NOW)
    run_epss(conn, bundle, FIXTURE.read_bytes())
    process(conn, bundle, now=NOW)
    run_epss(conn, bundle, epss_file({"CVE-2026-0020": (0.4249, 0.97)}), when=NOW + timedelta(days=1))
    assert take_rescore(conn) == set()  # 42% stays 42%: same fingerprint


def test_new_threat_gets_the_stored_score(conn: sqlite3.Connection, bundle: ConfigBundle) -> None:
    process(conn, bundle, now=NOW)
    run_epss(conn, bundle, FIXTURE.read_bytes())
    process(conn, bundle, now=NOW)
    store(conn, cve_event("CVE-2026-0020", "Fortinet", "FortiOS"))
    process(conn, bundle, now=NOW)
    assert conn.execute("SELECT epss FROM threats WHERE key = 'CVE-2026-0020'").fetchone()[0] == 0.42


def test_rank_only_for_the_top_tenth() -> None:
    from waldo.core.models import Level
    from waldo.notify.message import Message
    from waldo.notify.render import epss_rank

    def msg(pct: float) -> Message:
        return Message(finding_id=1, key="CVE-1", level=Level.HIGH, title="t", watch_id="w", watch_name="W",
                       epss=0.4, epss_percentile=pct)  # fmt: skip

    assert epss_rank(msg(0.97)) == "top 3%"
    assert epss_rank(msg(0.9999)) == "top 1%"
    assert epss_rank(msg(0.49)) is None
