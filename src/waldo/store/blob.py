"""Event payloads stored compressed (ADR-078).

An event's payload is its full JSON (title, description, every affected product and CPE). Across all
CVE records that is most of the database, and JSON compresses about five times. New payloads are
written as zlib blobs; rows written before are plain text and read as they are, until
``waldo db compact`` rewrites them.
"""

from __future__ import annotations

import zlib

LEVEL = 6


def pack(text: str) -> bytes:
    return zlib.compress(text.encode("utf-8"), LEVEL)


def unpack(value: str | bytes) -> str:
    if isinstance(value, bytes):
        return zlib.decompress(value).decode("utf-8")
    return value
