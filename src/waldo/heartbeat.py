"""Uptime Kuma push heartbeat: proves Waldo is alive (ARCHITECTURE §10)."""

from __future__ import annotations

from typing import Literal

import httpx

from waldo.logs import get_logger

log = get_logger(__name__)


def push(client: httpx.Client, url: str, status: Literal["up", "down"], message: str) -> bool:
    """Send one push. Never raises: a failed heartbeat is logged, Waldo keeps running."""
    target = httpx.URL(url).copy_merge_params({"status": status, "msg": message[:200], "ping": ""})
    try:
        response = client.get(target, timeout=10)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        log.warning("heartbeat failed", error=type(exc).__name__)
        return False
    log.debug("heartbeat sent", status=status)
    return True
