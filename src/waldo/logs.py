"""Structured logging. JSON for servers and containers, console for humans."""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path
from typing import Literal, TextIO

import structlog

LogFormat = Literal["json", "console"]

SECRET_KEYS = ("token", "password", "secret", "webhook", "api_key", "push_url")


# secrets that can appear inside a traceback's text: a URL in an exception message
SECRET_TEXT = [
    (re.compile(r"(api\.telegram\.org/bot)[^/\s'\"]+"), r"\1***"),
    (re.compile(r"(/api/webhooks/\d+/)[^/\s'\"?]+"), r"\1***"),
    (re.compile(r"((?:token|key|password|secret)=)[^&\s'\"]+", re.I), r"\1***"),
]


def _mask_secrets(_: object, __: str, event_dict: structlog.types.EventDict) -> structlog.types.EventDict:
    for key in list(event_dict):
        if any(marker in key.lower() for marker in SECRET_KEYS):
            event_dict[key] = "***"
    if isinstance(event_dict.get("exception"), str):
        text = event_dict["exception"]
        for pattern, repl in SECRET_TEXT:
            text = pattern.sub(repl, text)
        event_dict["exception"] = text
    return event_dict


class _CurrentStderr:
    """Resolve ``sys.stderr`` at write time, so a replaced or closed stream is never kept."""

    def write(self, text: str) -> int:
        return sys.stderr.write(text)

    def flush(self) -> None:
        sys.stderr.flush()


class RotatingFile:
    """Append to a log file; at ``max_bytes`` it becomes ``.1`` and older ones shift up to ``.<keep>``.

    For services without journald (launchd on macOS). Lines are written whole, so a rotation never
    splits one; the file is opened with 0600 because log lines may quote advisory text.
    """

    def __init__(self, path: Path, max_bytes: int = 10 * 1024 * 1024, keep: int = 5) -> None:
        self.path, self.max_bytes, self.keep = path, max_bytes, keep
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self._open()

    def _open(self) -> TextIO:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8", buffering=1)

    def _rotate(self) -> None:
        self._fh.close()
        for i in range(self.keep - 1, 0, -1):
            older = self.path.with_name(f"{self.path.name}.{i}")
            if older.exists():
                older.replace(self.path.with_name(f"{self.path.name}.{i + 1}"))
        self.path.replace(self.path.with_name(f"{self.path.name}.1"))
        self._fh = self._open()

    def write(self, text: str) -> int:
        if self._fh.tell() + len(text) > self.max_bytes and self._fh.tell() > 0:
            self._rotate()
        return self._fh.write(text)

    def flush(self) -> None:
        self._fh.flush()


def setup_logging(
    fmt: LogFormat = "console", level: int = logging.INFO, log_file: Path | None = None
) -> None:
    renderer: structlog.types.Processor = (
        structlog.processors.JSONRenderer() if fmt == "json" else structlog.dev.ConsoleRenderer(colors=False)
    )
    # JSON: the traceback goes into the record as text ("exception"); without this it was
    # logged as "exc_info": true and lost. Masking runs after, so it covers the traceback too.
    tracebacks: list[structlog.types.Processor] = (
        [structlog.processors.format_exc_info] if fmt == "json" else []
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            *tracebacks,
            _mask_secrets,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(
            file=RotatingFile(log_file) if log_file else _CurrentStderr()  # type: ignore[arg-type]
        ),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str = "waldo") -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)  # type: ignore[no-any-return]
