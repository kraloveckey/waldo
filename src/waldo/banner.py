"""The Waldo logo for terminals.

* Terminals that show images (iTerm2, WezTerm, kitty, Ghostty) get the real logo (data/logo.png).
* Every other terminal gets the helmet drawn in braille dots (2 by 4 dots per character, so the thin
  outline, the visor and the eyes survive) with the logo gradient (#6491df → #877de9).
* ``WALDO_LOGO=image|text|off`` overrides the choice; no colour without a terminal or with
  ``NO_COLOR`` (https://no-color.org); nothing fancy inside tmux / screen.
"""

from __future__ import annotations

import base64
import os
import sys
from importlib import resources
from typing import TextIO

# Generated once from the helmet in assets/logo.png: 24 columns, 10 rows of braille cells.
HELMET = [
    "      ⢀⣤⡶⠿⠛⠛⠛⠻⠷⣶⣤⡀",
    "    ⢀⣾⢟⣩⣤⣤⣤⣴⣶⣤⣤⣤⣍⣻⣦⡀",
    "  ⣠⣴⡿⠁⠋⠉⠉      ⠉⠉⠛⠻⢿⣦⣄",
    "⢀⣾⢟⣿⠁               ⣮⠻⣷⡄",
    "⣿⠃⢸⡏    ⣿      ⣿⡆   ⢿⡇⠘⣿",
    "⣿⡀⢸⣇    ⣿      ⣿⡇   ⣼⡇⢀⣿",
    "⠘⢿⣌⡿    ⠉      ⠉   ⢠⣿⣠⡿⠃",
    "  ⠙⠻⣶⣤⣄⣀        ⣀⣀⢠⣿⠟⠋",
    "    ⠘⢿⣯⣛⠛⠻⠿⠿⠿⠿⠟⠛⣛⣵⠟⠁",
    "      ⠈⠛⠷⣶⣤⣤⣤⣴⣶⠿⠛⠁",
]
START = (0x64, 0x91, 0xDF)
END = (0x87, 0x7D, 0xE9)
ACCENT = (0xEF, 0x96, 0x78)
TAGLINE = "Where's Waldo? Watching the world for your stack."
IMAGE_COLUMNS = 10


def _rgb(c: tuple[int, int, int], text: str) -> str:
    return f"\033[38;2;{c[0]};{c[1]};{c[2]}m{text}\033[0m"


def _mix(t: float) -> tuple[int, int, int]:
    t = min(max(t, 0.0), 1.0)
    return (
        round(START[0] + (END[0] - START[0]) * t),
        round(START[1] + (END[1] - START[1]) * t),
        round(START[2] + (END[2] - START[2]) * t),
    )


def use_color(stream: TextIO) -> bool:
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def image_protocol() -> str | None:
    """'iterm' or 'kitty' when the terminal can show the real logo, else None."""
    choice = os.environ.get("WALDO_LOGO", "").lower()
    if choice in ("text", "off") or os.environ.get("TMUX") or os.environ.get("STY"):
        return None
    program = os.environ.get("TERM_PROGRAM", "")
    if program in ("iTerm.app", "WezTerm") or os.environ.get("LC_TERMINAL") == "iTerm2":
        return "iterm"
    if os.environ.get("TERM") == "xterm-kitty" or os.environ.get("KITTY_WINDOW_ID") or program == "ghostty":
        return "kitty"
    return "iterm" if choice == "image" else None


def _logo_png() -> bytes:
    return resources.files("waldo").joinpath("data/logo.png").read_bytes()


def image_sequence(protocol: str, columns: int = IMAGE_COLUMNS) -> str:
    data = base64.b64encode(_logo_png()).decode()
    if protocol == "kitty":
        chunks = [data[i : i + 4096] for i in range(0, len(data), 4096)]
        out = []
        for i, chunk in enumerate(chunks):
            more = 1 if i < len(chunks) - 1 else 0
            head = f"a=T,f=100,c={columns},m={more}" if i == 0 else f"m={more}"
            out.append(f"\033_G{head};{chunk}\033\\")
        return "".join(out)
    return f"\033]1337;File=inline=1;width={columns};preserveAspectRatio=1:{data}\a"


def _text_block(version: str, details: list[str], color: bool) -> list[str]:
    lines = [f"Waldo {version}", TAGLINE, *details]
    if not color:
        return lines
    name = "\033[1m" + "".join(_rgb(_mix(k / 4), ch) for k, ch in enumerate("Waldo")) + "\033[0m"
    out = [f"{name} {_rgb(ACCENT, '▰')} \033[2m{version}\033[0m", f"\033[3m{TAGLINE}\033[0m"]
    return out + [f"\033[2m{d}\033[0m" for d in details]


def banner(version: str, details: list[str] | None = None, *, color: bool = True) -> str:
    """The braille helmet with the name and details on its right."""
    text = _text_block(version, details or [], color)
    first = (len(HELMET) - len(text)) // 2
    width = max(len(r) for r in HELMET)
    lines = []
    for i, row in enumerate(HELMET):
        art = row.ljust(width)
        if color:
            span = len(HELMET) + width
            art = "".join(_rgb(_mix((i * 2 + x) / span), ch) if ch != " " else ch for x, ch in enumerate(art))
        side = text[i - first] if 0 <= i - first < len(text) else ""
        lines.append(f"{art}    {side}".rstrip())
    return "\n".join(lines)


def print_banner(version: str, details: list[str] | None = None, stream: TextIO | None = None) -> None:
    stream = stream or sys.stderr
    if os.environ.get("WALDO_LOGO", "").lower() == "off":
        return
    color = use_color(stream)
    protocol = image_protocol() if color else None
    if protocol:
        stream.write(image_sequence(protocol) + "\n")
        stream.write("\n".join(_text_block(version, details or [], color)) + "\n\n")
    else:
        stream.write(banner(version, details, color=color) + "\n\n")
    stream.flush()
