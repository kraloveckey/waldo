"""Watchlist edits from the CLI (ADR-052)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from waldo.reports import watch_yaml
from waldo.watch import (
    WatchEditError,
    add,
    check,
    from_suggestion,
    item_bounds,
    new_item,
    remove,
    set_active,
    set_version,
    write,
)

TEXT = """# my watchlist
items:
  # ===== identity =====
  - id: keycloak
    name: Keycloak
    category: identity
    match:
      aliases: ['\\bkeycloak\\b']   # comment kept
    # deployed: { version: "x" }

  - id: nginx
    name: nginx
    category: service
    deployed: { version: "1.24.0", probe: { url: "https://x.example/", header: Server } }
    match: { aliases: ['\\bnginx\\b'] }

  # ===== desktop =====
  - id: gimp
    name: GIMP
    category: desktop
    active: false
    match: { aliases: ['\\bgimp\\b'] }
"""


def test_bounds_leave_section_headers_outside() -> None:
    lines = TEXT.splitlines()
    assert [(w, lines[s], lines[e - 1]) for w, s, e in item_bounds(lines)] == [
        ("keycloak", "  - id: keycloak", '    # deployed: { version: "x" }'),
        ("nginx", "  - id: nginx", "    match: { aliases: ['\\bnginx\\b'] }"),
        ("gimp", "  - id: gimp", "    match: { aliases: ['\\bgimp\\b'] }"),
    ]


def test_add_remove_round_trip() -> None:
    block = new_item("grafana", "Grafana", "service", vendors=["Grafana Labs"], aliases=[r"\bgrafana\b"],
                     cpes=[], purls=[], version="11.2.0")  # fmt: skip
    added = add(TEXT, block)
    assert added.endswith("  - id: grafana\n    name: \"Grafana\"\n    category: service\n    match:\n"
                          "      vendors: [\"Grafana Labs\"]\n      aliases: ['\\bgrafana\\b']\n"
                          "    deployed: { version: \"11.2.0\" }\n")  # fmt: skip
    assert remove(added, "grafana") == TEXT
    with pytest.raises(WatchEditError, match="exists"):
        add(TEXT, new_item("nginx", "x", "service", vendors=["x"], aliases=[], cpes=[], purls=[]))


def test_versions_and_switches() -> None:
    v = set_version(TEXT, "nginx", "1.26.2")
    assert 'deployed: { version: "1.26.2", probe: { url: "https://x.example/", header: Server } }' in v
    k = set_version(TEXT, "keycloak", "26.0.5")
    assert '    # deployed: { version: "x" }\n    deployed: { version: "26.0.5" }\n' in k
    assert set_version(k, "keycloak", None) == TEXT
    assert "  - id: gimp\n    name: GIMP\n    category: desktop\n    match" in set_active(TEXT, "gimp", True)
    assert "    active: false\n    match: { aliases: ['\\bnginx" in set_active(TEXT, "nginx", False)
    with pytest.raises(WatchEditError, match="no item"):
        set_version(TEXT, "nope", "1")


def test_suggestion_block() -> None:
    yaml_text = watch_yaml("Grafana", "seen on 3 hosts", category="service", aliases=["grafana"])
    block = from_suggestion(yaml_text, "grafana")
    assert block[0] == "  - id: grafana" and block[1] == "    # seen on 3 hosts"
    assert all(ln.startswith("    ") for ln in block[1:])


def test_check_and_write_keep_backups(config_dir: Path) -> None:
    path = config_dir / "watchlist.yaml"
    text = path.read_text()
    assert check(config_dir, text) == []
    assert check(config_dir, text.replace("items:", "itemz:", 1)) != []
    now = datetime(2026, 12, 14, 12, tzinfo=UTC)
    first = write(path, text + "\n", now)
    second = write(path, text, now)
    assert first != second and first.exists() and second.exists()


def test_watch_list_uses_defaults(config_dir: Path) -> None:
    from typer.testing import CliRunner

    from waldo.cli import app

    out = CliRunner().invoke(app, ["--config-dir", str(config_dir), "--data-dir", str(config_dir / "d"),
                                   "watch", "list"])  # fmt: skip
    assert out.exit_code == 0, out.output
    assert "keycloak" in out.output and "crown_jewel" in out.output
