"""Load and validate the configuration directory.

Every problem becomes an :class:`Issue` with file, line and dotted path, so the user can fix
it without guessing. Loading never raises for user mistakes – it returns issues instead.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ValidationError

from waldo.config.schema import (
    ChannelsFile,
    RulesFile,
    SourcesFile,
    TelegramChannel,
    Watchlist,
)
from waldo.config.yamlsrc import EnvMode, Path_, YamlDoc, format_path, load_yaml

CONFIG_FILES: dict[str, type[BaseModel]] = {
    "watchlist": Watchlist,
    "sources": SourcesFile,
    "channels": ChannelsFile,
    "rules": RulesFile,
}
_UNION_TAGS = {"telegram", "discord", "email", "google_chat", "apprise"}


@dataclass(frozen=True)
class Issue:
    severity: Literal["error", "warning"]
    file: str
    line: int | None
    path: str
    message: str
    env_vars: tuple[str, ...] = ()  # set for "environment variable not set" warnings

    def __str__(self) -> str:
        where = f"{self.file}:{self.line}" if self.line else self.file
        return f"{self.severity.upper():7} {where} {self.path}: {self.message}"


@dataclass
class ConfigBundle:
    watchlist: Watchlist
    sources: SourcesFile
    channels: ChannelsFile
    rules: RulesFile
    files: dict[str, Path] = field(default_factory=dict)


@dataclass
class LoadResult:
    bundle: ConfigBundle | None
    issues: list[Issue]

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "warning"]


def file_name(name: str, example: bool) -> str:
    return f"{name}.example.yaml" if example else f"{name}.yaml"


def _clean_loc(loc: tuple[Any, ...], doc: YamlDoc) -> Path_:
    """Map a pydantic error location to a YAML path (drops discriminator tags)."""
    out: Path_ = ()
    for part in loc:
        candidate = (*out, part)
        if candidate not in doc.lines and isinstance(part, str) and part in _UNION_TAGS:
            continue
        out = candidate
    return out


def _inactive(data: Any, path: Path_) -> bool:
    """True when the list item that contains ``path`` has ``active: false``."""
    if len(path) >= 2 and isinstance(data, dict):
        container = data.get(path[0])
        if isinstance(container, list) and isinstance(path[1], int) and path[1] < len(container):
            item = container[path[1]]
            return isinstance(item, dict) and item.get("active") is False
    return False


def _parse_file(
    name: str, path: Path, env: Mapping[str, str] | None, mode: EnvMode, issues: list[Issue]
) -> tuple[BaseModel | None, YamlDoc | None]:
    fname = path.name
    if not path.is_file():
        issues.append(Issue("error", fname, None, "<file>", f"not found in {path.parent}"))
        return None, None
    try:
        doc = load_yaml(path.read_text(encoding="utf-8"), env=env, mode=mode)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        issues.append(Issue("error", fname, line, "<yaml>", str(getattr(exc, "problem", exc))))
        return None, None
    if not isinstance(doc.data, dict):
        issues.append(Issue("error", fname, 1, "<root>", "expected a mapping at the top level"))
        return None, doc

    for env_path, names in doc.unset_env.items():
        if _inactive(doc.data, env_path):
            continue
        issues.append(
            Issue(
                "warning",
                fname,
                doc.line_of(env_path),
                format_path(env_path),
                f"environment variable not set: {', '.join(names)}",
                env_vars=tuple(names),
            )
        )

    model_cls = CONFIG_FILES[name]
    try:
        model = model_cls.model_validate(doc.data)
    except ValidationError as exc:
        for err in exc.errors():
            loc = _clean_loc(tuple(err["loc"]), doc)
            msg = err["msg"].removeprefix("Value error, ")
            issues.append(Issue("error", fname, doc.line_of(loc), format_path(loc), msg))
        return None, doc
    return model, doc


def _check_channel_ref(
    ref: str, channels: ChannelsFile, fname: str, line: int | None, path: str, issues: list[Issue]
) -> None:
    channel_id, _, topic = ref.partition(":")
    channel = channels.get(channel_id)
    if channel is None:
        issues.append(Issue("error", fname, line, path, f"unknown channel {channel_id!r}"))
        return
    if topic:
        if not isinstance(channel, TelegramChannel):
            issues.append(Issue("error", fname, line, path, f"topics are only for telegram: {ref!r}"))
        elif topic not in channel.topics:
            issues.append(Issue("error", fname, line, path, f"telegram channel has no topic {topic!r}"))
    if not channel.active:
        issues.append(Issue("warning", fname, line, path, f"channel {channel_id!r} is inactive"))


def _cross_checks(bundle: ConfigBundle, docs: dict[str, YamlDoc], issues: list[Issue]) -> None:
    rules_doc, watch_doc = docs["rules"], docs["watchlist"]
    rules_name, watch_name = bundle.files["rules"].name, bundle.files["watchlist"].name

    for err_path, message in bundle.rules.compile_all():
        issues.append(Issue("error", rules_name, rules_doc.line_of(err_path), format_path(err_path), message))

    for group in ("security", "release"):
        rules = getattr(bundle.rules, group)
        for idx, rule in enumerate(rules[:-1]):
            if rule.when.strip() == "true":
                rule_path: Path_ = (group, idx, "when")
                issues.append(
                    Issue("warning", rules_name, rules_doc.line_of(rule_path), format_path(rule_path),
                          "rule always matches; rules below it are unreachable")
                )  # fmt: skip

    for r_idx, route in enumerate(bundle.rules.routes):
        for c_idx, ref in enumerate(route.channels):
            p: Path_ = ("routes", r_idx, "channels", c_idx)
            _check_channel_ref(ref, bundle.channels, rules_name, rules_doc.line_of(p), format_path(p), issues)

    if bundle.rules.fleet is not None:
        for c_idx, ref in enumerate(bundle.rules.fleet.channels):
            p = ("fleet", "channels", c_idx)
            _check_channel_ref(ref, bundle.channels, rules_name, rules_doc.line_of(p), format_path(p), issues)
        if not any(s.type == "wazuh" and s.active for s in bundle.sources.sources):
            p = ("fleet",)
            issues.append(Issue("warning", rules_name, rules_doc.line_of(p), format_path(p),
                                "fleet rules are set but no active wazuh source feeds them"))  # fmt: skip

    # every other section that sends somewhere: a typo there would fail only when it is due
    for name in type(bundle.rules).model_fields:
        section = getattr(bundle.rules, name)
        if name == "fleet" or not hasattr(section, "channels"):
            continue
        for c_idx, ref in enumerate(section.channels):
            p = (name, "channels", c_idx)
            _check_channel_ref(ref, bundle.channels, rules_name, rules_doc.line_of(p), format_path(p), issues)
    for c_idx, ref in enumerate(bundle.rules.environment_channels):
        p = ("environment_channels", c_idx)
        _check_channel_ref(ref, bundle.channels, rules_name, rules_doc.line_of(p), format_path(p), issues)

    for i_idx, item in enumerate(bundle.watchlist.items):
        for c_idx, ref in enumerate(item.channels):
            p = ("items", i_idx, "channels", c_idx)
            _check_channel_ref(ref, bundle.channels, watch_name, watch_doc.line_of(p), format_path(p), issues)


def load_config(
    config_dir: Path,
    *,
    example: bool = False,
    env: Mapping[str, str] | None = None,
    env_mode: EnvMode = EnvMode.RESOLVE,
) -> LoadResult:
    issues: list[Issue] = []
    models: dict[str, BaseModel] = {}
    docs: dict[str, YamlDoc] = {}
    files: dict[str, Path] = {}
    for name in CONFIG_FILES:
        path = config_dir / file_name(name, example)
        files[name] = path
        model, doc = _parse_file(name, path, env, env_mode, issues)
        if model is not None and doc is not None:
            models[name] = model
            docs[name] = doc

    if len(models) != len(CONFIG_FILES):
        return LoadResult(None, issues)

    bundle = ConfigBundle(
        watchlist=models["watchlist"],  # type: ignore[arg-type]
        sources=models["sources"],  # type: ignore[arg-type]
        channels=models["channels"],  # type: ignore[arg-type]
        rules=models["rules"],  # type: ignore[arg-type]
        files=files,
    )
    _cross_checks(bundle, docs, issues)
    has_errors = any(i.severity == "error" for i in issues)
    return LoadResult(None if has_errors else bundle, issues)
