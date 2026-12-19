from __future__ import annotations

import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "config"
NAMES = ("watchlist", "sources", "channels", "rules")


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    """A working config directory made from the example files."""
    target = tmp_path / "config"
    target.mkdir()
    for name in NAMES:
        shutil.copy(EXAMPLES / f"{name}.example.yaml", target / f"{name}.yaml")
    return target


def replace_in(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text, f"{old!r} not found in {path.name}"
    path.write_text(text.replace(old, new, 1))
