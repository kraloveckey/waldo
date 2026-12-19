"""Replay recorded days through the whole pipeline (ADR-066).

Every ``tests/fixtures/replay/*.jsonl.gz`` (from ``waldo replay export``) runs with the example config:
correlate, match, score, plan, render. Checked:

* every message fits its channel: Telegram HTML is well formed and within 4096 characters, buttons
  are valid; Discord embeds keep Discord's limits and mention nobody; mails build;
* digests: every part fits;
* the run is deterministic;
* the findings equal ``<name>.expected.json`` – a change of matching or scoring shows up as a diff.
  After an intended change: ``WALDO_UPDATE_GOLDEN=1 uv run pytest tests/test_replay.py``.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from test_notify import ENV
from waldo.config.loader import ConfigBundle, load_config
from waldo.notify.channels import email_parts
from waldo.replay import ReplayResult, load, run

DAYS = sorted((Path(__file__).parent / "fixtures" / "replay").glob("*.jsonl.gz"))
TELEGRAM_TAGS = {"b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "a", "code", "pre", "blockquote"}


class TelegramHtml(HTMLParser):
    """Telegram's HTML subset: known tags, balanced, links with an href."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in TELEGRAM_TAGS:
            self.errors.append(f"tag <{tag}>")
        if tag == "a" and not (dict(attrs).get("href") or "").startswith(("https://", "http://")):
            self.errors.append("link without http(s) href")
        self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unbalanced </{tag}>")
        else:
            self.stack.pop()


def telegram_ok(text: str) -> list[str]:
    parser = TelegramHtml()
    parser.feed(text)
    parser.close()
    errors = parser.errors + ([f"unclosed {parser.stack}"] if parser.stack else [])
    if len(text) > 4096:
        errors.append(f"{len(text)} characters")
    return errors


def buttons_ok(payload: dict[str, Any]) -> list[str]:
    errors = []
    for row in (payload.get("reply_markup") or {}).get("inline_keyboard", []):
        if len(row) > 8:
            errors.append("more than 8 buttons in a row")
        for b in row:
            if not b.get("text"):
                errors.append("button without text")
            if "url" in b and not str(b["url"]).startswith(("https://", "http://")):
                errors.append(f"button url {b['url']!r}")
            if "callback_data" in b and len(str(b["callback_data"]).encode()) > 64:
                errors.append("callback_data over 64 bytes")
    return errors


def discord_ok(payload: dict[str, Any]) -> list[str]:
    errors = []
    if payload.get("allowed_mentions", {}).get("parse") != []:
        errors.append("allowed_mentions must parse nothing")
    content = str(payload.get("content") or "")
    if "@everyone" in content or "@here" in content:
        errors.append("mass mention in content")
    embeds = payload.get("embeds") or []
    if len(embeds) > 10:
        errors.append("more than 10 embeds")
    total = 0
    for e in embeds:
        for key, limit in (("title", 256), ("description", 4096)):
            total += len(str(e.get(key) or ""))
            if len(str(e.get(key) or "")) > limit:
                errors.append(f"{key} over {limit}")
        author = str((e.get("author") or {}).get("name") or "")
        footer = str((e.get("footer") or {}).get("text") or "")
        total += len(author) + len(footer)
        if len(author) > 256 or len(footer) > 2048:
            errors.append("author / footer too long")
        fields = e.get("fields") or []
        if len(fields) > 25:
            errors.append("more than 25 fields")
        for f in fields:
            total += len(f["name"]) + len(f["value"])
            if len(f["name"]) > 256 or len(f["value"]) > 1024 or not f["value"]:
                errors.append(f"field {f['name']!r}: {len(f['value'])} characters")
    if total > 6000:
        errors.append(f"embeds total {total} characters")
    return errors


@pytest.fixture(scope="module")
def bundle(tmp_path_factory: pytest.TempPathFactory) -> ConfigBundle:
    from conftest import EXAMPLES, NAMES

    target = tmp_path_factory.mktemp("config")
    for name in NAMES:
        (target / f"{name}.yaml").write_text((EXAMPLES / f"{name}.example.yaml").read_text())
    result = load_config(target, env=ENV)
    assert result.bundle is not None, result.issues
    return result.bundle


def _now(day: Path) -> datetime:
    found = re.search(r"(\d{4}-\d{2}-\d{2})", day.name)
    assert found, "replay files are named after their day: <name>-YYYY-MM-DD.jsonl.gz"
    return datetime.fromisoformat(found[1] + "T12:00:00+00:00").astimezone(UTC)


def _summary(result: ReplayResult) -> dict[str, Any]:
    return {
        "events": result.events,
        "known": result.known,
        "threats": result.threats,
        "findings": dict(sorted(result.findings.items())),
        "messages": dict(sorted(result.per_channel().items())),
        "digest_parts": {ref: len(parts) for ref, parts in sorted(result.digests.items())},
        "snapshot": [" | ".join(row) for row in result.snapshot],
    }


@pytest.mark.skipif(not DAYS, reason="no recorded days in tests/fixtures/replay")
@pytest.mark.parametrize("day", DAYS, ids=lambda p: p.name)
def test_replay(day: Path, bundle: ConfigBundle) -> None:
    now = _now(day)
    events = load(day)
    result = run(events, bundle, now)
    assert result.events > 0

    problems: list[str] = []
    for m in result.messages:
        where = f"{m.threat_key} → {m.channel_ref}"
        if m.channel_ref.startswith("discord"):
            problems += [f"{where}: {e}" for e in discord_ok(m.payload)]
        else:
            problems += [f"{where}: {e}" for e in telegram_ok(str(m.payload["text"])) + buttons_ok(m.payload)]
            subject, html_doc, plain = email_parts(m.payload)
            if "\n" in subject or not html_doc or not plain:
                problems.append(f"{where}: mail does not build")
    for ref, parts in result.digests.items():
        for n, part in enumerate(parts):
            if ref.startswith("discord"):
                if len(part) > 4096:
                    problems.append(f"digest {ref} part {n}: {len(part)} characters")
            elif not ref.startswith("email"):
                problems += [f"digest {ref} part {n}: {e}" for e in telegram_ok(part)]
    assert not problems, "\n".join(problems[:30])

    assert _summary(run(events, bundle, now)) == _summary(result), "the same day gave a different result"

    golden = day.with_name(day.name.removesuffix(".jsonl.gz") + ".expected.json")
    summary = _summary(result)
    if os.environ.get("WALDO_UPDATE_GOLDEN") == "1" or not golden.exists():
        golden.write_text(json.dumps(summary, indent=1, ensure_ascii=False) + "\n")
    expected = json.loads(golden.read_text())
    hint = "findings changed for a recorded day; if intended: WALDO_UPDATE_GOLDEN=1 uv run pytest tests/test_replay.py"  # noqa: E501
    assert summary == expected, hint
