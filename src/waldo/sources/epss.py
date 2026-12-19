"""EPSS: the daily file of exploitation probabilities from FIRST (ADR-028).

One download a day covers every CVE, so new threats get a score as soon as they appear. The file is
``epss_scores-current.csv.gz``: a comment line with the model version and score date, then
``cve,epss,percentile``. The per-CVE API (``api.first.org/data/v1/epss``) is refused here: it answers
100 CVEs per request and would need thousands of requests for the same data.
"""

from __future__ import annotations

import csv
import gzip
import io
import re

import httpx

from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HEADER_RE = re.compile(r"model_version:(?P<model>[^,]+),score_date:(?P<date>[0-9-]{10})")
MIN_ROWS = 1000  # the real file has hundreds of thousands; fewer means a truncated or wrong file
DEFAULT_MAX_MB = 32
API_HINT = (
    "expected the daily CSV file; set urls to"
    " https://epss.empiricalsecurity.com/epss_scores-current.csv.gz (the per-CVE API is not used)"
)


def parse(body: bytes) -> tuple[dict[str, tuple[float, float]], str | None]:
    """Return {CVE: (epss, percentile)} and "model v…, scores of YYYY-MM-DD" if the header names them."""
    if body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError) as exc:
            raise SourceParseError(f"broken gzip: {exc}") from exc
    text = body.decode("utf-8", errors="replace")
    if text.lstrip().startswith("{"):
        raise SourceParseError(API_HINT)
    lines = io.StringIO(text)
    first = lines.readline()
    about = None
    if first.startswith("#"):
        found = HEADER_RE.search(first)
        if found:
            about = f"model {found['model']}, scores of {found['date']}"
    else:
        lines.seek(0)
    reader = csv.DictReader(io.StringIO(lines.read(), newline=""))
    try:
        if not reader.fieldnames or not {"cve", "epss", "percentile"} <= set(reader.fieldnames):
            raise SourceParseError(f"unexpected columns {reader.fieldnames}; {API_HINT}")
        rows = list(reader)
    except csv.Error as exc:
        raise SourceParseError(f"broken CSV: {exc}") from None
    scores: dict[str, tuple[float, float]] = {}
    for row in rows:
        cve = (row.get("cve") or "").strip()
        try:
            epss, pct = float(row["epss"]), float(row["percentile"])
        except (TypeError, ValueError):
            continue
        if CVE_RE.match(cve) and 0 <= epss <= 1 and 0 <= pct <= 1:
            scores[cve] = (epss, pct)
    if len(scores) < MIN_ROWS:
        raise SourceParseError(f"only {len(scores)} scores in the file, expected at least {MIN_ROWS}")
    return scores, about


class EpssSource(BaseSource):
    type = "epss"

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        got = fetch(
            client,
            [str(u) for u in self.config.urls],
            etag=state.etag,
            last_modified=state.last_modified,
            cached_url=state.last_url,
            max_bytes=(self.config.max_mb or DEFAULT_MAX_MB) * 1024 * 1024,
        )
        new_state = SourceState(etag=got.etag, last_modified=got.last_modified, last_url=got.url)
        if got.not_modified:
            return FetchResult(state=new_state, not_modified=True, url=got.url)
        scores, about = parse(got.body)
        notes = [f"{len(scores)} CVEs scored" + (f" ({about})" if about else "")]
        return FetchResult(state=new_state, url=got.url, notes=notes, scores=scores)
