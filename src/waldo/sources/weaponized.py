"""Ready-made exploits and detection templates (ADR-058): Metasploit, Exploit-DB, Nuclei.

A PoC on GitHub says someone showed a flaw can be triggered. These three say more:

* **Metasploit** – a module in the framework: point, click, shell. Read from
  ``db/modules_metadata_base.json`` in rapid7/metasploit-framework (exploit and auxiliary modules).
* **Exploit-DB** – an archived exploit; ``verified`` entries were tested by the Exploit-DB team.
  Read from ``files_exploits.csv`` of the official GitLab mirror.
* **Nuclei** – a template in projectdiscovery/nuclei-templates: the flaw is checked (and often
  triggered) at internet scale by anyone with one command. Read from ``cves.json``.

Every year is read by default: an old CVE on a fleet host with a Metasploit module is exactly what the
signal is for. ``backfill`` (for example ``1825d``) skips entries whose CVEs are all older.

One event per module, entry or template, with its CVE ids and a reference. Metasploit modules,
verified Exploit-DB entries and Nuclei templates are ``verified`` references: they raise the
threat's exploit maturity to *weaponized* (rule ``exploit_maturity == 'weaponized'``). Unverified
Exploit-DB entries count as a public PoC. Nothing is downloaded beyond the index files; exploit code
is linked, never fetched or run.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from datetime import UTC, date, datetime
from typing import Any

import httpx

from waldo.core.models import Event, Reference
from waldo.sources.base import BaseSource, FetchResult, SourceParseError, SourceState
from waldo.sources.http import fetch

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
MAX_BYTES = 96 * 1024 * 1024

METASPLOIT_URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
)
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"


def _cves(values: Any) -> list[str]:
    text = " ".join(values) if isinstance(values, list) else str(values or "")
    return list(dict.fromkeys(f"CVE-{y}-{n}" for y, n in CVE_RE.findall(text)))


def _date(value: Any) -> datetime | None:
    try:
        return datetime.combine(date.fromisoformat(str(value)[:10]), datetime.min.time(), UTC)
    except ValueError:
        return None


# ---------------------------------------------------------------- parsers


def parse_metasploit(raw: bytes, source_id: str) -> Iterator[Event]:
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise SourceParseError(f"not JSON: {exc}") from None
    if not isinstance(data, dict):
        raise SourceParseError("unexpected shape: not an object of modules")
    for key, m in data.items():
        if not isinstance(m, dict) or m.get("type") not in ("exploit", "auxiliary"):
            continue
        cves = _cves(m.get("references"))
        if not cves:
            continue
        path = str(m.get("path") or "").lstrip("/")
        url = f"https://github.com/rapid7/metasploit-framework/blob/master/{path}" if path else None
        kind = "exploit" if m.get("type") == "exploit" else "scanner"
        name = str(m.get("name") or key)
        yield Event(
            source_id=source_id,
            guid=str(m.get("fullname") or key),
            kind="intel",
            title=f"Metasploit: {name}"[:300],
            url=url,
            published_at=_date(m.get("disclosure_date")),
            ids=cves,
            summary=(str(m.get("description") or "").strip()[:500] or None),
            references=[
                Reference(
                    url=url, type=kind, source_id=source_id, title=f"Metasploit: {name}"[:120], verified=True
                )
            ]
            if url
            else [],
        )


def parse_exploitdb(raw: bytes, source_id: str) -> Iterator[Event]:
    text = raw.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    try:
        if not reader.fieldnames or "codes" not in reader.fieldnames or "id" not in reader.fieldnames:
            raise SourceParseError("unexpected columns: not files_exploits.csv")
        rows = list(reader)
    except csv.Error as exc:
        raise SourceParseError(f"broken CSV: {exc}") from None
    for row in rows:
        cves = _cves(row.get("codes"))
        if not cves:
            continue
        edb = str(row.get("id") or "").strip()
        if not edb.isdigit():
            continue
        url = f"https://www.exploit-db.com/exploits/{edb}"
        verified = str(row.get("verified") or "").strip() == "1"
        title = str(row.get("description") or f"EDB-{edb}").strip()
        yield Event(
            source_id=source_id,
            guid=f"EDB-{edb}",
            kind="intel",
            title=f"Exploit-DB: {title}"[:300],
            url=url,
            published_at=_date(row.get("date_published")),
            ids=[*cves, f"EDB-{edb}"],
            references=[
                Reference(
                    url=url,
                    type="exploit",
                    source_id=source_id,
                    title=f"Exploit-DB {edb}{' (verified)' if verified else ''}",
                    verified=verified,
                )
            ],
        )


def parse_nuclei(raw: bytes, source_id: str) -> Iterator[Event]:
    lines = raw.decode("utf-8", errors="replace").splitlines()
    seen = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            t = json.loads(line)
        except ValueError:
            continue
        if not isinstance(t, dict):
            continue
        seen += 1
        cves = _cves(t.get("ID"))
        path = str(t.get("file_path") or "")
        if not cves or not path:
            continue
        raw_info = t.get("Info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        url = f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{path}"
        name = str(info.get("Name") or cves[0])
        yield Event(
            source_id=source_id,
            guid=path,
            kind="intel",
            title=f"Nuclei: {name}"[:300],
            url=url,
            ids=cves,
            summary=(str(info.get("Description") or "").strip()[:500] or None),
            references=[
                Reference(
                    url=url, type="scanner", source_id=source_id, title=f"Nuclei: {name}"[:120], verified=True
                )
            ],
        )
    if lines and not seen:
        raise SourceParseError("not JSON lines: not cves.json")


# ---------------------------------------------------------------- sources


class _IndexSource(BaseSource):
    default_url = ""

    def _get(
        self, client: httpx.Client, state: SourceState
    ) -> tuple[bytes | None, SourceState, str, list[str]]:
        urls = [str(u) for u in self.config.urls] or [self.default_url]
        got = fetch(
            client,
            urls,
            etag=state.etag,
            last_modified=state.last_modified,
            cached_url=state.last_url,
            max_bytes=MAX_BYTES,
        )
        if got.not_modified:
            return None, state, got.url, got.attempts
        return (
            got.body,
            SourceState(etag=got.etag, last_modified=got.last_modified, last_url=got.url),
            got.url,
            got.attempts,
        )

    def parse(self, raw: bytes) -> Iterator[Event]:
        raise NotImplementedError

    def fetch(self, client: httpx.Client, state: SourceState) -> FetchResult:
        body, new_state, url, notes = self._get(client, state)
        if body is None:
            return FetchResult(state=state, not_modified=True, url=url, notes=notes)
        events = list(self.parse(body))
        if self.config.backfill:  # optional: skip entries whose CVEs are all older than this
            oldest = (datetime.now(UTC) - self.config.backfill).year
            events = [e for e in events if any(int(i[4:8]) >= oldest for i in e.ids if i.startswith("CVE-"))]
        return FetchResult(
            events=events, state=new_state, url=url, notes=[*notes, f"{len(events)} with CVE ids"]
        )


class MetasploitSource(_IndexSource):
    type = "metasploit"
    default_url = METASPLOIT_URL

    def parse(self, raw: bytes) -> Iterator[Event]:
        return parse_metasploit(raw, self.id)


class ExploitdbSource(_IndexSource):
    type = "exploitdb"
    default_url = EXPLOITDB_URL

    def parse(self, raw: bytes) -> Iterator[Event]:
        return parse_exploitdb(raw, self.id)


class NucleiSource(_IndexSource):
    type = "nuclei"
    default_url = NUCLEI_URL

    def parse(self, raw: bytes) -> Iterator[Event]:
        return parse_nuclei(raw, self.id)


SIGMA_REPO = "https://github.com/SigmaHQ/sigma/blob/master/"


def parse_sigma(raw: bytes) -> Iterator[Event]:
    """SigmaHQ's tree: rules for a CVE live under a folder or file named after it (ADR-077)."""
    try:
        data = json.loads(raw)
    except ValueError:
        raise SourceParseError("sigma: tree is not JSON") from None
    tree = data.get("tree") if isinstance(data, dict) else None
    if not isinstance(tree, list):
        raise SourceParseError("sigma: no tree")
    rules: dict[str, list[str]] = {}
    for node in tree:
        path = str(node.get("path", "")) if isinstance(node, dict) else ""
        if node.get("type") != "blob" or not path.startswith("rules") or not path.endswith(".yml"):
            continue
        for year, num in CVE_RE.findall(path):
            rules.setdefault(f"CVE-{year}-{num}", []).append(path)
    for cve, paths in sorted(rules.items()):
        refs = [
            Reference(url=SIGMA_REPO + p, type="scanner", source_id="sigma", verified=False,
                      title=f"Sigma rule: {p.rsplit('/', 1)[-1]}")
            for p in sorted(paths)[:3]
        ]  # fmt: skip
        yield Event(source_id="sigma", guid=cve, kind="intel", title=f"{cve}: Sigma detection rules",
                    url=refs[0].url, ids=[cve], references=refs,
                    summary=f"{len(paths)} Sigma rule(s) detect exploitation.")  # fmt: skip


class SigmaSource(_IndexSource):
    """Detection rules from SigmaHQ: links next to the fix, no signal of their own (ADR-077)."""

    type = "sigma"
    default_url = "https://api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1"

    def parse(self, raw: bytes) -> Iterator[Event]:
        for event in parse_sigma(raw):
            yield event.model_copy(update={"source_id": self.config.id,
                                           "references": [r.model_copy(update={"source_id": self.config.id})
                                                          for r in event.references]})  # fmt: skip
