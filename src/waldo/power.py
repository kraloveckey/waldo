"""Is the machine running on battery? Used to pause the service on a laptop (ADR-060).

macOS asks ``pmset -g ps``; Linux reads ``/sys/class/power_supply``. ``None`` means unknown (a desktop,
a server, a container): Waldo then never pauses.
"""

from __future__ import annotations

import platform
import subprocess
from pathlib import Path

from waldo.logs import get_logger

log = get_logger(__name__)

SYS_POWER = Path("/sys/class/power_supply")


def parse_pmset(text: str) -> bool | None:
    """``Now drawing from 'Battery Power'`` → True, ``'AC Power'`` → False, anything else → None."""
    first = text.splitlines()[0] if text else ""
    if "'Battery Power'" in first:
        return True
    if "'AC Power'" in first:
        return False
    return None


def linux_on_battery(root: Path = SYS_POWER) -> bool | None:
    """On battery when there is a battery and no mains or USB supply is online."""
    if not root.is_dir():
        return None
    battery, mains_online = False, False
    for supply in root.iterdir():
        try:
            kind = (supply / "type").read_text().strip()
            if kind == "Battery":
                battery = True
            elif (
                kind in ("Mains", "USB", "USB_C", "USB_PD") and (supply / "online").read_text().strip() == "1"
            ):
                mains_online = True
        except OSError:
            continue
    if not battery:
        return None
    return not mains_online


def on_battery() -> bool | None:
    system = platform.system()
    if system == "Darwin":
        try:
            done = subprocess.run(
                ["/usr/bin/pmset", "-g", "ps"], capture_output=True, text=True, timeout=5, check=False
            )
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("power source unknown", error=type(exc).__name__)
            return None
        return parse_pmset(done.stdout)
    if system == "Linux":
        return linux_on_battery()
    return None
