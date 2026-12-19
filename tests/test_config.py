from pathlib import Path

from conftest import EXAMPLES, replace_in
from waldo.config.loader import LoadResult, load_config
from waldo.config.yamlsrc import EnvMode


def load(config_dir: Path, **env: str) -> LoadResult:
    return load_config(config_dir, env=env)


def messages(result: LoadResult) -> list[str]:
    return [str(i) for i in result.issues]


def test_examples_are_valid_without_env() -> None:
    result = load_config(EXAMPLES, example=True, env_mode=EnvMode.KEEP)
    assert result.issues == []
    assert result.bundle is not None
    assert len(result.bundle.watchlist.items) > 10


def test_unset_env_is_a_warning_with_line(config_dir: Path) -> None:
    result = load(config_dir)
    assert result.bundle is not None
    assert result.errors == []
    tg = [i for i in result.warnings if "TELEGRAM_BOT_TOKEN" in i.message]
    assert tg and tg[0].file == "channels.yaml" and tg[0].line == 7


def test_env_is_substituted(config_dir: Path) -> None:
    result = load(config_dir, TELEGRAM_BOT_TOKEN="123:abc")
    assert result.bundle is not None
    tg = result.bundle.channels.get("tg-security")
    assert tg is not None and tg.type == "telegram"
    assert tg.bot_token.get_secret_value() == "123:abc"
    assert "123:abc" not in repr(tg)


def test_inactive_channel_env_not_reported(config_dir: Path) -> None:
    result = load(config_dir)
    assert not any("APPRISE_NTFY_URL" in i.message for i in result.issues)


def test_bad_regex_points_to_line(config_dir: Path) -> None:
    replace_in(config_dir / "watchlist.yaml", "aliases: ['\\bkeycloak\\b']", "aliases: ['(keycloak']")
    result = load(config_dir)
    assert result.bundle is None
    err = result.errors[0]
    assert err.file == "watchlist.yaml"
    assert err.path == "items[0].match.aliases[0]"
    assert err.line is not None and err.line > 10
    assert "invalid regex" in err.message


def test_typo_in_key_is_an_error(config_dir: Path) -> None:
    replace_in(config_dir / "watchlist.yaml", "aliases: ['\\bkeycloak\\b']", "alises: ['keycloak']")
    result = load(config_dir)
    assert any("alises" in i.path and "Extra inputs" in i.message for i in result.errors)


def test_discord_mentions_must_be_none(config_dir: Path) -> None:
    replace_in(
        config_dir / "channels.yaml", "allowed_mentions: none                  #", "allowed_mentions: all #"
    )
    result = load(config_dir)
    err = next(i for i in result.errors if "allowed_mentions" in i.path)
    assert err.path == "channels[1].allowed_mentions"


def test_route_to_unknown_channel(config_dir: Path) -> None:
    replace_in(
        config_dir / "rules.yaml", "channels: [tg-security:critical, discord-critical]", "channels: [slack-x]"
    )
    result = load(config_dir)
    assert any("unknown channel 'slack-x'" in i.message and i.file == "rules.yaml" for i in result.errors)


def test_route_to_unknown_topic(config_dir: Path) -> None:
    replace_in(config_dir / "rules.yaml", "tg-security:digest", "tg-security:nope")
    result = load(config_dir)
    assert any("no topic 'nope'" in i.message for i in result.errors)


def test_rule_with_unknown_name(config_dir: Path) -> None:
    replace_in(config_dir / "rules.yaml", '"matched and kev"', '"matched and kve"')
    result = load(config_dir)
    err = next(i for i in result.errors if "kve" in i.message)
    assert err.path == "security[0].when" and err.line is not None


def test_rule_cannot_call_functions(config_dir: Path) -> None:
    replace_in(config_dir / "rules.yaml", '"matched and kev"', "\"__import__('os')\"")
    result = load(config_dir)
    assert any("forbidden construct" in i.message for i in result.errors)


def test_duplicate_watch_id(config_dir: Path) -> None:
    replace_in(config_dir / "watchlist.yaml", "- id: openvpn", "- id: keycloak")
    result = load(config_dir)
    assert any("duplicate watch item id: keycloak" in i.message for i in result.errors)


def test_yaml_syntax_error_has_line(config_dir: Path) -> None:
    (config_dir / "sources.yaml").write_text("sources:\n  - id: [unclosed\n")
    result = load(config_dir)
    err = next(i for i in result.errors if i.file == "sources.yaml")
    assert err.line is not None


def test_missing_file(config_dir: Path) -> None:
    (config_dir / "rules.yaml").unlink()
    result = load(config_dir)
    assert any(i.file == "rules.yaml" and "not found" in i.message for i in result.errors)


def test_invalid_duration_and_timezone(config_dir: Path) -> None:
    replace_in(config_dir / "rules.yaml", "timezone: Europe/Kyiv", "timezone: Mars/Base")
    replace_in(config_dir / "sources.yaml", "interval: 30m", "interval: soon")
    result = load(config_dir)
    text = "\n".join(messages(result))
    assert "unknown timezone" in text
    assert "invalid duration" in text


def test_a_typo_in_any_channel_list_is_an_error(config_dir: Path) -> None:
    from conftest import replace_in

    replace_in(config_dir / "rules.yaml", "# weekly_report:\n#   channels: [tg-security:digest]",
               "weekly_report:\n  channels: [email-securit]")  # fmt: skip
    result = load_config(config_dir, env={})
    assert any("email-securit" in i.message and i.severity == "error" for i in result.issues), result.issues
