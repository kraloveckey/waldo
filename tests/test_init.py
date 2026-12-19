from pathlib import Path

from typer.testing import CliRunner

from waldo.cli import app
from waldo.config.examples import examples_dir, init_config
from waldo.config.loader import load_config

cli = CliRunner()


def test_examples_are_found_in_checkout() -> None:
    assert (examples_dir() / "watchlist.example.yaml").is_file()


def test_init_creates_valid_config_and_keeps_existing(tmp_path: Path) -> None:
    target = tmp_path / "cfg"
    first = init_config(target)
    assert [r.action for r in first] == ["created"] * 4
    assert load_config(target, env={}).bundle is not None

    (target / "watchlist.yaml").write_text("# mine\n")
    second = init_config(target)
    assert [r.action for r in second] == ["kept"] * 4
    assert (target / "watchlist.yaml").read_text() == "# mine\n"

    third = init_config(target, force=True)
    assert [r.action for r in third] == ["overwritten"] * 4


def test_cli_hint_when_config_missing(tmp_path: Path) -> None:
    res = cli.invoke(app, ["--config-dir", str(tmp_path), "collect"])
    assert res.exit_code == 1
    assert "config init" in res.output
    res = cli.invoke(app, ["--config-dir", str(tmp_path), "config", "validate"])
    assert res.exit_code == 1 and "config init" in res.output


def test_cli_init(tmp_path: Path) -> None:
    res = cli.invoke(app, ["--config-dir", str(tmp_path / "c"), "config", "init"])
    assert res.exit_code == 0, res.output
    assert res.output.count("created") == 4
    assert "Next steps" in res.output
