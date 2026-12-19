"""Locate the bundled example configs and copy them into a config directory."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import waldo
from waldo.config.loader import CONFIG_FILES, file_name


class ExamplesNotFoundError(FileNotFoundError):
    pass


def examples_dir() -> Path:
    """Installed wheel: ``waldo/examples``. Source checkout (editable): ``<repo>/config``."""
    package = Path(waldo.__file__).resolve().parent
    for candidate in (package / "examples", package.parent.parent / "config"):
        if all((candidate / file_name(n, example=True)).is_file() for n in CONFIG_FILES):
            return candidate
    raise ExamplesNotFoundError("bundled example configs not found; reinstall Waldo")


@dataclass(frozen=True)
class InitResult:
    path: Path
    action: Literal["created", "overwritten", "kept"]


def init_config(target: Path, *, force: bool = False) -> list[InitResult]:
    """Copy ``<name>.example.yaml`` to ``<target>/<name>.yaml``. Existing files are kept unless ``force``."""
    source = examples_dir()
    target.mkdir(parents=True, exist_ok=True)
    results: list[InitResult] = []
    for name in CONFIG_FILES:
        dst = target / file_name(name, example=False)
        if dst.exists() and not force:
            results.append(InitResult(dst, "kept"))
            continue
        action: Literal["created", "overwritten"] = "overwritten" if dst.exists() else "created"
        shutil.copyfile(source / file_name(name, example=True), dst)
        results.append(InitResult(dst, action))
    return results
