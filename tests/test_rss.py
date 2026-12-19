"""RSS and Atom feeds (ADR-051)."""

from __future__ import annotations

import pytest

from waldo.sources.base import SourceParseError
from waldo.sources.rss import parse_feed, plain

RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>PSIRT</title>
<item><title>FortiOS - Heap overflow in sslvpnd</title>
<link>https://fortiguard.fortinet.com/psirt/FG-IR-24-015</link>
<guid>https://fortiguard.fortinet.com/psirt/FG-IR-24-015</guid>
<pubDate>Tue, 09 Dec 2026 15:00:00 +0000</pubDate>
<description>&lt;p&gt;A heap overflow &lt;b&gt;CVE-2026-21762&lt;/b&gt; is exploited in the wild.&lt;/p&gt;
</description>
</item>
<item><title>Advisory without a link</title></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Labs</title>
<entry><id>tag:labs,2026:1</id><title>Pre-auth RCE chain (CVE-2026-1111, CVE-2026-2222)</title>
<link rel="alternate" href="https://labs.example/rce"/><updated>2026-12-10T08:00:00Z</updated>
<summary>Details inside.</summary></entry>
<entry><id>tag:labs,2026:2</id><title>Our new office</title><link href="https://labs.example/office"/></entry>
</feed>"""


def test_rss_advisory() -> None:
    events, notes = parse_feed(RSS, "fortinet-psirt", "advisory", 100)
    assert len(events) == 1 and notes == ["an entry without a title or a link: skipped"]
    e = events[0]
    assert e.kind == "advisory" and e.ids == ["CVE-2026-21762", "FG-IR-24-015"]
    assert e.summary == "A heap overflow CVE-2026-21762 is exploited in the wild."
    assert e.published_at is not None and e.published_at.isoformat() == "2026-12-09T15:00:00+00:00"
    assert e.references[0].type == "advisory" and e.references[0].url == e.url


def test_atom_news_keeps_only_entries_with_cves() -> None:
    events, _ = parse_feed(ATOM, "watchtowr", "news", 100)
    assert [e.ids for e in events] == [["CVE-2026-1111", "CVE-2026-2222"]]
    assert events[0].url == "https://labs.example/rce" and events[0].references[0].type == "news"


def test_entities_are_refused() -> None:
    bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel></channel></rss>'
    with pytest.raises(SourceParseError, match="entities"):
        parse_feed(bomb, "x", "advisory", 100)
    with pytest.raises(SourceParseError, match="not XML"):
        parse_feed(b"<html><body>oops", "x", "advisory", 100)


def test_plain_unescapes_twice_and_drops_tags() -> None:
    assert plain("&amp;lt;b&amp;gt;Bold&amp;lt;/b&amp;gt; &amp;amp; more") == "Bold & more"


def test_an_entry_listed_twice_is_one_event() -> None:
    item = RSS.split(b"<item>")[1].split(b"</item>")[0]
    twice = RSS.replace(b"<item>" + item + b"</item>", (b"<item>" + item + b"</item>") * 2, 1)
    events, notes = parse_feed(twice, "fortinet-psirt", "advisory", 100)
    assert len(events) == 1 and any("listed twice" in n for n in notes)
