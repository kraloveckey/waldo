"""Explicit ``--env-file`` support (used by launchd and native systemd installs).

Format: ``KEY=VALUE`` per line, ``#`` comments, optional single or double quotes.
Variables already present in the environment are never overridden; the caller warns about them.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


class EnvFileError(ValueError):
    pass


def parse_env_file(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        match = _LINE_RE.match(raw)
        if not match:
            raise EnvFileError(f"line {number}: expected KEY=VALUE")
        key, value = match.group(1), match.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def insecure_permissions(path: Path) -> bool:
    """True when group or others can read the file (POSIX only)."""
    if os.name != "posix":
        return False
    return bool(path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))


def load_env_file(path: Path) -> tuple[list[str], dict[str, str]]:
    """Load into ``os.environ`` without overriding.

    Returns the keys that were set, and the keys the environment shadows with a different value
    (``"empty"`` or ``"different value"``; values themselves are never returned).
    """
    values = parse_env_file(path.read_text(encoding="utf-8"))
    loaded: list[str] = []
    shadowed: dict[str, str] = {}
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
        elif os.environ[key] != value:
            shadowed[key] = "empty" if not os.environ[key] else "different value"
    return loaded, shadowed
