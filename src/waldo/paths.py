"""Resolution of configuration and data directories.

Precedence (highest first): explicit CLI option, environment variable, per-OS default.
Defaults come from platformdirs, so the same code works on Linux and macOS:

- Linux:  ~/.config/waldo and ~/.local/share/waldo
- macOS:  ~/Library/Application Support/waldo (both)

Server installs pass ``--config-dir /etc/waldo --data-dir /var/lib/waldo`` explicitly.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import platformdirs

APP_NAME = "waldo"
ENV_CONFIG_DIR = "WALDO_CONFIG_DIR"
ENV_DATA_DIR = "WALDO_DATA_DIR"


@dataclass(frozen=True)
class Paths:
    config_dir: Path
    data_dir: Path
    config_source: str
    data_source: str

    @property
    def db_file(self) -> Path:
        return self.data_dir / "waldo.db"

    @property
    def lock_file(self) -> Path:
        """Held by the service for its whole life: one service per data directory."""
        return self.data_dir / "waldo.lock"

    @property
    def work_lock_file(self) -> Path:
        """Held while the database is written: a service cycle, or a command such as collect."""
        return self.data_dir / "waldo.work.lock"

    @property
    def dryrun_dir(self) -> Path:
        return self.data_dir / "dryrun"


def _pick(option: Path | None, env_name: str, default: str) -> tuple[Path, str]:
    if option is not None:
        return option.expanduser(), "option"
    env_value = os.environ.get(env_name)
    if env_value:
        return Path(env_value).expanduser(), f"env {env_name}"
    return Path(default), "default"


def resolve_paths(config_dir: Path | None = None, data_dir: Path | None = None) -> Paths:
    cfg, cfg_src = _pick(config_dir, ENV_CONFIG_DIR, platformdirs.user_config_dir(APP_NAME))
    dat, dat_src = _pick(data_dir, ENV_DATA_DIR, platformdirs.user_data_dir(APP_NAME))
    return Paths(config_dir=cfg, data_dir=dat, config_source=cfg_src, data_source=dat_src)
