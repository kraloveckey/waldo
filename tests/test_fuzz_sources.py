"""Feed content is untrusted input: whatever a server answers, a source either returns events or fails
with FetchError / SourceParseError. Any other exception is a "crashed" source in the log – a bug.

Hypothesis throws random bodies at every source of the example config: bytes, JSON of any shape,
broken XML / CSV / JSON lines, empty and huge-ish answers, odd status codes and content types.
A deeper run: WALDO_FUZZ_EXAMPLES=2000 uv run pytest tests/test_fuzz_sources.py
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from test_notify import ENV
from waldo.config.loader import load_config
from waldo.sources import REGISTRY, build_source
from waldo.sources.base import SourceParseError, SourceState
from waldo.sources.http import FetchError
from waldo.sources.osv import OsvAsk, OsvSource

EXPECTED = (FetchError, SourceParseError)

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=30),
    lambda children: (
        st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=12), children, max_size=5)
    ),
    max_leaves=25,
)
KEYS = [
    "vulnerabilities", "cve", "containers", "cna", "data", "items", "entries", "id", "references",
    "affected", "cveMetadata", "cveId", "published", "totalResults", "hits", "_source", "result",
]  # fmt: skip
shaped = st.dictionaries(st.sampled_from(KEYS), json_values, max_size=6)
xmlish = st.builds(
    lambda tag, body: f"<?xml version='1.0'?><rss><channel><{tag}>{body}</{tag}></channel></rss>",
    st.sampled_from(["item", "entry", "title", "link"]),
    st.text(max_size=80),
)
csvish = st.builds(
    lambda rows: "id,file,description,date_published,codes,verified\n" + rows, st.text(max_size=120)
)
bodies = st.one_of(
    st.binary(max_size=400),
    json_values.map(lambda v: json.dumps(v).encode()),
    shaped.map(lambda v: json.dumps(v).encode()),
    xmlish.map(str.encode),
    csvish.map(str.encode),
    st.lists(shaped.map(json.dumps), max_size=4).map(lambda lines: "\n".join(lines).encode()),
)
answers = st.tuples(
    st.sampled_from([200, 200, 200, 204, 301, 403, 404, 429, 500]),
    st.sampled_from(
        ["application/json", "application/xml", "text/csv", "text/html", "application/octet-stream"]
    ),
    bodies,
)


def _sources(config_dir: Path) -> list[object]:
    result = load_config(config_dir, env=ENV)
    assert result.bundle is not None, result.issues
    out = []
    for source in result.bundle.sources.sources:
        if source.type in REGISTRY:
            plugin = build_source(source)
            if hasattr(plugin, "pause"):  # no politeness delays against a fake server
                plugin.pause = 0
            if isinstance(plugin, OsvSource):  # it asks only what the fleet needs: give it questions
                plugin.asks = [OsvAsk("CVE-2026-1000", "openssl", "3.0.2", "Ubuntu:22.04:LTS"),
                               OsvAsk("CVE-2026-1001", "django", "5.1.2", "PyPI")]  # fmt: skip
            if plugin is not None:
                out.append(plugin)
    return out


@pytest.fixture(scope="module")
def plugins(tmp_path_factory: pytest.TempPathFactory) -> list[object]:
    from conftest import EXAMPLES, NAMES

    target = tmp_path_factory.mktemp("config")
    for name in NAMES:
        (target / f"{name}.yaml").write_text((EXAMPLES / f"{name}.example.yaml").read_text())
    return _sources(target)


def test_every_registered_type_is_in_the_example(plugins: list[object]) -> None:
    covered = {type(p).type for p in plugins}  # type: ignore[attr-defined]
    assert covered >= set(REGISTRY) - {"wazuh"}  # wazuh is commented out in the example


@settings(
    max_examples=int(os.environ.get("WALDO_FUZZ_EXAMPLES", "60")),
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(answer=answers)
def test_sources_never_crash(plugins: list[object], answer: tuple[int, str, bytes]) -> None:
    status, content_type, body = answer

    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": content_type}
        if status == 301:
            headers["location"] = str(request.url)
        return httpx.Response(status, content=body, headers=headers)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        for plugin in plugins:
            with contextlib.suppress(*EXPECTED):
                plugin.fetch(client, SourceState())  # type: ignore[attr-defined]
