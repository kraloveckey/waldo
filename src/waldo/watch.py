"""Edit watchlist.yaml from the command line (ADR-052): add, switch off, remove, set a version.

The file is yours and full of comments, so it is edited as text, never re-serialised: a new item is
appended after the last one, a removed item's lines are cut, a version is one line. Every change is
checked by loading the whole configuration from a temporary copy before anything is written, shown
as a diff, and written only with ``--apply`` – with a timestamped backup next to the file (the
newest five are kept).
"""

from __future__ import annotations

import difflib
import json
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from waldo.config.loader import load_config

ITEM_RE = re.compile(r"^  - id:\s*(\S+)\s*(?:#.*)?$")
KEEP_BACKUPS = 5


class WatchEditError(ValueError):
    """The change cannot be made; the message says why."""


def _q(value: str) -> str:
    """A YAML scalar: JSON quoting is valid YAML and escapes everything that matters."""
    return json.dumps(value, ensure_ascii=False)


def _sq(value: str) -> str:
    """A regex in single quotes, as the watchlist writes them (backslashes stay literal)."""
    return "'" + value.replace("'", "''") + "'"


def item_bounds(lines: list[str], item_id: str | None = None) -> list[tuple[str, int, int]]:
    """(id, first line, line after the last) of every item, or of one; trailing blank lines and
    the next section's comment header stay outside the item."""
    starts = [(m[1], i) for i, ln in enumerate(lines) if (m := ITEM_RE.match(ln))]
    out = []
    for n, (wid, start) in enumerate(starts):
        end = starts[n + 1][1] if n + 1 < len(starts) else len(lines)
        for j in range(start + 1, end):  # a top-level key ends the items list
            if lines[j] and not lines[j].startswith((" ", "#")):
                end = j
                break
        while end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].startswith("  #")):
            end -= 1
        if item_id is None or wid == item_id:
            out.append((wid, start, end))
    return out


def _one(lines: list[str], item_id: str) -> tuple[int, int]:
    found = item_bounds(lines, item_id)
    if not found:
        raise WatchEditError(f"no item with id {item_id!r} (waldo watch list)")
    return found[0][1], found[0][2]


def new_item(
    item_id: str,
    name: str,
    category: str,
    *,
    vendors: list[str],
    aliases: list[str],
    cpes: list[str],
    purls: list[str],
    criticality: str | None = None,
    exposure: str | None = None,
    github: str | None = None,
    eol: str | None = None,
    version: str | None = None,
) -> list[str]:
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", item_id):
        raise WatchEditError("id: lowercase letters, digits, '.', '_' and '-'")
    if not (vendors or aliases or cpes or purls):
        raise WatchEditError("give at least one of --vendor, --alias, --cpe, --purl")
    out = [f"  - id: {item_id}", f"    name: {_q(name)}", f"    category: {category}"]
    if criticality:
        out.append(f"    criticality: {criticality}")
    if exposure:
        out.append(f"    exposure: {exposure}")
    out.append("    match:")
    if vendors:
        out.append(f"      vendors: [{', '.join(_q(v) for v in vendors)}]")
    if cpes:
        out.append(f"      cpe: [{', '.join(_q(c) for c in cpes)}]")
    if purls:
        out.append(f"      purl: [{', '.join(_q(p) for p in purls)}]")
    if aliases:
        out.append(f"      aliases: [{', '.join(_sq(a) for a in aliases)}]")
    if github:
        out.append(f"    releases: {{ github: {github}, notify: [major, minor, security] }}")
    if eol:
        out.append(f"    eol: {eol}")
    if version:
        out.append(f"    deployed: {{ version: {_q(version)} }}")
    return out


def add(text: str, block: list[str]) -> str:
    lines = text.splitlines()
    ids = {wid for wid, _, _ in item_bounds(lines)}
    m = ITEM_RE.match(block[0])
    if m and m[1] in ids:
        raise WatchEditError(f"an item with id {m[1]!r} exists already")
    bounds = item_bounds(lines)
    at = bounds[-1][2] if bounds else len(lines)
    lines[at:at] = ["", *block]
    return "\n".join(lines) + "\n"


def remove(text: str, item_id: str) -> str:
    lines = text.splitlines()
    start, end = _one(lines, item_id)
    while end < len(lines) and not lines[end].strip():
        end += 1  # one blank separator goes with it
    del lines[start:end]
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + "\n"


def set_active(text: str, item_id: str, active: bool) -> str:
    lines = text.splitlines()
    start, end = _one(lines, item_id)
    for i in range(start + 1, end):
        if re.match(r"^    active:\s*", lines[i]):
            if active:
                del lines[i]
            else:
                lines[i] = "    active: false"
            return "\n".join(lines) + "\n"
    if active:
        raise WatchEditError(f"{item_id} is already active")
    at = next((i for i in range(start + 1, end) if lines[i].startswith("    match:")), end)
    lines.insert(at, "    active: false")  # with the item's settings, before its match block
    return "\n".join(lines) + "\n"


def set_version(text: str, item_id: str, version: str | None) -> str:
    """deployed.version: one line. A probe in a multi-line deployed block is left alone."""
    lines = text.splitlines()
    start, end = _one(lines, item_id)
    for i in range(start + 1, end):
        line = lines[i]
        if re.match(r"^    deployed:\s*\{", line):
            inner = line.split("{", 1)[1].rsplit("}", 1)[0]
            parts = [p.strip() for p in re.split(r",(?![^{]*\})", inner) if p.strip()]
            parts = [p for p in parts if not p.startswith("version:")]
            if version:
                parts.insert(0, f"version: {_q(version)}")
            if parts:
                lines[i] = f"    deployed: {{ {', '.join(parts)} }}"
            else:
                del lines[i]
            return "\n".join(lines) + "\n"
        if re.match(r"^    deployed:\s*$", line):
            for j in range(i + 1, end):
                if not lines[j].startswith("      "):
                    break
                if re.match(r"^      version:", lines[j]):
                    if version:
                        lines[j] = f"      version: {_q(version)}"
                    else:
                        del lines[j]
                    return "\n".join(lines) + "\n"
            if version:
                lines.insert(i + 1, f"      version: {_q(version)}")
            return "\n".join(lines) + "\n"
    if not version:
        raise WatchEditError(f"{item_id} has no deployed version")
    lines.insert(end, f"    deployed: {{ version: {_q(version)} }}")
    return "\n".join(lines) + "\n"


def from_suggestion(yaml_text: str, item_id: str) -> list[str]:
    """A suggestion's YAML (``waldo suggest``) as an item block; its comment lines go inside."""
    comments = [ln.strip() for ln in yaml_text.splitlines() if ln.strip().startswith("#")]
    body = [ln for ln in yaml_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not body or not body[0].startswith("- id:"):
        raise WatchEditError("the suggestion has no id line")
    block = [f"  - id: {item_id}"]
    block += [f"    {c}" for c in comments]
    block += ["  " + ln for ln in body[1:]]
    return block


def check(config_dir: Path, watchlist_text: str) -> list[str]:
    """Load the whole configuration with this watchlist from a temporary copy; [] when valid."""
    with tempfile.TemporaryDirectory(prefix="waldo-watch-") as tmp:
        for path in config_dir.glob("*.yaml"):
            if path.is_file():
                shutil.copy2(path, Path(tmp) / path.name)
        (Path(tmp) / "watchlist.yaml").write_text(watchlist_text, encoding="utf-8")
        result = load_config(Path(tmp))
    if result.bundle is not None:
        return []
    return [str(i) for i in result.errors] or ["invalid"]


def diff(old: str, new: str, path: Path) -> str:
    return "".join(
        difflib.unified_diff(old.splitlines(True), new.splitlines(True), str(path), f"{path} (new)", n=2)
    )


def write(path: Path, new: str, now: datetime) -> Path:
    backup = path.with_name(f"{path.name}.bak-{now:%Y%m%d-%H%M%S}")
    n = 1
    while backup.exists():  # two changes in one second: keep both backups
        n += 1
        backup = path.with_name(f"{path.name}.bak-{now:%Y%m%d-%H%M%S}-{n}")
    shutil.copy2(path, backup)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(new, encoding="utf-8")
    tmp.replace(path)
    for old in sorted(path.parent.glob(f"{path.name}.bak-*"))[:-KEEP_BACKUPS]:
        old.unlink(missing_ok=True)
    return backup
