"""YAML loading that remembers line numbers and substitutes ${ENV} references.

Line numbers let `waldo config validate` point at the exact place of an error,
e.g. ``watchlist.yaml:42 items[3].match.aliases[0]: invalid regex``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import yaml

Path_ = tuple[str | int, ...]
ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class EnvMode(Enum):
    RESOLVE = "resolve"  # substitute, record unset variables
    KEEP = "keep"  # leave ${VAR} untouched (validating examples, no secrets needed)


@dataclass
class YamlDoc:
    data: Any
    lines: dict[Path_, int]
    env_refs: dict[Path_, list[str]] = field(default_factory=dict)
    unset_env: dict[Path_, list[str]] = field(default_factory=dict)

    def line_of(self, path: Path_) -> int | None:
        """Line of the deepest known prefix of ``path``."""
        for cut in range(len(path), -1, -1):
            line = self.lines.get(path[:cut])
            if line is not None:
                return line
        return None


def _walk(node: yaml.Node, path: Path_, lines: dict[Path_, int]) -> None:
    lines[path] = node.start_mark.line + 1
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            _walk(value_node, (*path, str(key_node.value)), lines)
    elif isinstance(node, yaml.SequenceNode):
        for idx, child in enumerate(node.value):
            _walk(child, (*path, idx), lines)


def _substitute(
    value: Any,
    path: Path_,
    env: Mapping[str, str],
    mode: EnvMode,
    refs: dict[Path_, list[str]],
    unset: dict[Path_, list[str]],
) -> Any:
    if isinstance(value, dict):
        return {k: _substitute(v, (*path, str(k)), env, mode, refs, unset) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, (*path, i), env, mode, refs, unset) for i, v in enumerate(value)]
    if isinstance(value, str) and "${" in value:
        names = ENV_RE.findall(value)
        if names:
            refs[path] = names
        if mode is EnvMode.KEEP:
            return value
        missing = [n for n in names if not env.get(n)]
        if missing:
            unset[path] = missing

        def repl(match: re.Match[str]) -> str:
            return env.get(match.group(1), "")

        return ENV_RE.sub(repl, value)
    return value


def load_yaml(text: str, env: Mapping[str, str] | None = None, mode: EnvMode = EnvMode.RESOLVE) -> YamlDoc:
    """Parse YAML safely. Raises ``yaml.YAMLError`` on syntax errors."""
    node = yaml.compose(text, Loader=yaml.SafeLoader)
    lines: dict[Path_, int] = {}
    if node is None:
        return YamlDoc(data=None, lines=lines)
    _walk(node, (), lines)
    data = yaml.safe_load(text)
    refs: dict[Path_, list[str]] = {}
    unset: dict[Path_, list[str]] = {}
    data = _substitute(data, (), os.environ if env is None else env, mode, refs, unset)
    return YamlDoc(data=data, lines=lines, env_refs=refs, unset_env=unset)


def format_path(path: Path_) -> str:
    out = ""
    for part in path:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}" if out else str(part)
    return out or "<root>"
