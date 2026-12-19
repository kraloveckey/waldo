"""Incremental parsing of a top-level JSON array.

Lets a source read only the head of a large array (newest-first logs) and stop the download early.
"""

from __future__ import annotations

import codecs
import json
from collections.abc import Iterable, Iterator
from typing import Any


class JsonStreamError(ValueError):
    pass


def iter_array(chunks: Iterable[bytes]) -> Iterator[Any]:
    """Yield the elements of a top-level JSON array as they become complete."""
    decoder = json.JSONDecoder()
    utf8 = codecs.getincrementaldecoder("utf-8")()
    buf = ""
    pos = 0
    started = False
    for chunk in chunks:
        try:
            buf += utf8.decode(chunk)
        except UnicodeDecodeError:
            raise JsonStreamError("not UTF-8 text") from None
        while True:
            # skip whitespace and separators
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(buf):
                break
            if not started:
                if buf[pos] != "[":
                    raise JsonStreamError("expected a JSON array")
                started = True
                pos += 1
                continue
            if buf[pos] == "]":
                return
            try:
                item, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                break  # element not complete yet: read more
            yield item
            pos = end
        # drop consumed text so the buffer stays small
        buf, pos = buf[pos:], 0
    if not started:
        raise JsonStreamError("empty document")
    raise JsonStreamError("array not closed (truncated download?)")
