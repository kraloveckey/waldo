"""Waldo command line interface.

Global options come first: ``waldo --config-dir /etc/waldo --env-file /etc/waldo/waldo.env run``.
Exit codes: 0 ok · 1 validation / runtime error · 2 wrong usage (typer) · 3 already running.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

from waldo import __version__
from waldo.config.loader import CONFIG_FILES, LoadResult, load_config
from waldo.config.yamlsrc import EnvMode
from waldo.envfile import EnvFileError, insecure_permissions, load_env_file
from waldo.logs import LogFormat, setup_logging
from waldo.notify.message import LEVEL_ICON
from waldo.paths import Paths, resolve_paths

if TYPE_CHECKING:
    from waldo.collect import SourceRun
    from waldo.config.loader import ConfigBundle
    from waldo.config.schema import FleetRules
    from waldo.service import Kind, Spec

app = typer.Typer(add_completion=False, help="Waldo – threat intel and release watch.")
config_app = typer.Typer(no_args_is_help=True, help="Inspect and validate configuration.")
app.add_typer(config_app, name="config")

EXIT_ALREADY_RUNNING = 3
LOCK_WAIT_S = 900


@dataclass
class State:
    paths: Paths
    env_file: Path | None = None


def _state(ctx: typer.Context) -> State:
    obj = ctx.find_root().obj
    assert isinstance(obj, State)
    return obj


def _version(value: bool) -> None:
    if value:
        typer.echo(f"waldo {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    config_dir: Annotated[
        Path | None, typer.Option(help="Config directory [env: WALDO_CONFIG_DIR, default: per-OS]")
    ] = None,
    data_dir: Annotated[
        Path | None, typer.Option(help="Data directory [env: WALDO_DATA_DIR, default: per-OS]")
    ] = None,
    env_file: Annotated[
        Path | None, typer.Option(help="Load KEY=VALUE secrets from this file (never overrides env)")
    ] = None,
    log_format: Annotated[str, typer.Option(help="console | json")] = "console",
    log_file: Annotated[
        Path | None,
        typer.Option(help="Write logs to this file, rotated at 10 MB (services without journald)"),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    if log_format not in ("console", "json"):
        raise typer.BadParameter("must be console or json", param_hint="--log-format")
    fmt: LogFormat = "json" if log_format == "json" else "console"
    # `run` is a service: info logs. Interactive commands: warnings only, unless -v.
    level = logging.DEBUG if verbose else logging.INFO if ctx.invoked_subcommand == "run" else logging.WARNING
    setup_logging(fmt, level, log_file)
    if env_file is not None:
        if not env_file.is_file():
            raise typer.BadParameter(f"{env_file} not found", param_hint="--env-file")
        if insecure_permissions(env_file):
            typer.echo(f"WARNING {env_file} is readable by group/others; run: chmod 600 {env_file}", err=True)
        try:
            _, shadowed = load_env_file(env_file)
        except EnvFileError as exc:
            raise typer.BadParameter(f"{env_file}: {exc}", param_hint="--env-file") from None
        for key, how in sorted(shadowed.items()):
            typer.echo(
                f"WARNING {key} from {env_file} is ignored: the environment already has it ({how});"
                f" run: unset {key}",
                err=True,
            )
    ctx.obj = State(
        paths=resolve_paths(config_dir, data_dir), env_file=env_file.resolve() if env_file else None
    )
    if ctx.invoked_subcommand is None:  # plain `waldo`: the logo, then the commands
        from waldo.banner import print_banner

        if sys.stdout.isatty():
            print_banner(__version__, [], stream=sys.stdout)
        typer.echo(ctx.get_help())
        raise typer.Exit()


def _print_issues(result: LoadResult) -> None:
    for issue in result.issues:
        typer.echo(str(issue), err=issue.severity == "error")


def _missing_all(result: LoadResult) -> bool:
    missing = {i.file for i in result.errors if i.path == "<file>"}
    return len(missing) == len(CONFIG_FILES)


def _dir_flag(state: State) -> str:
    return f" --config-dir {state.paths.config_dir}" if state.paths.config_source == "option" else ""


def _init_hint(state: State) -> str:
    cmd = f"waldo{_dir_flag(state)} config init"
    return f"no configuration in {state.paths.config_dir}; create it with: {cmd}"


def _load_or_exit(state: State) -> LoadResult:
    result = load_config(state.paths.config_dir)
    if result.bundle is None:
        if _missing_all(result):
            typer.echo(_init_hint(state), err=True)
            raise typer.Exit(1)
        _print_issues(result)
        typer.echo(
            f"configuration in {state.paths.config_dir} is invalid; run: waldo config validate", err=True
        )
        raise typer.Exit(1)
    _print_warning_summary(result)
    return result


def _print_warning_summary(result: LoadResult) -> None:
    """Other commands show config warnings compactly; `config validate` shows every one."""
    env = Counter(v for i in result.warnings for v in i.env_vars)
    for issue in result.warnings:
        if not issue.env_vars:
            typer.echo(str(issue), err=True)
    if env:
        names = ", ".join(f"{name} ({n})" if n > 1 else name for name, n in sorted(env.items()))
        typer.echo(f"WARNING unset environment variables: {names} (details: waldo config validate)", err=True)


# ---------------------------------------------------------------- config


@config_app.command("validate")
def config_validate(
    ctx: typer.Context,
    example: Annotated[bool, typer.Option(help="Validate *.example.yaml instead of *.yaml")] = False,
    no_env: Annotated[bool, typer.Option(help="Do not resolve ${VAR}; useful in CI without secrets")] = False,
    strict: Annotated[bool, typer.Option(help="Treat warnings as errors")] = False,
) -> None:
    """Validate the four config files and cross-references between them."""
    state = _state(ctx)
    result = load_config(
        state.paths.config_dir, example=example, env_mode=EnvMode.KEEP if no_env else EnvMode.RESOLVE
    )
    if not example and _missing_all(result):
        typer.echo(_init_hint(state), err=True)
        raise typer.Exit(1)
    _print_issues(result)
    errors, warnings = len(result.errors), len(result.warnings)
    failed = errors > 0 or (strict and warnings > 0)
    if result.bundle is not None:
        b = result.bundle
        typer.echo(
            f"watchlist: {len(b.watchlist.items)} items · sources: {len(b.sources.sources)} · "
            f"channels: {len(b.channels.channels)} · routes: {len(b.rules.routes)}"
        )
    typer.echo(f"{'FAILED' if failed else 'OK'}: {errors} error(s), {warnings} warning(s)")
    raise typer.Exit(1 if failed else 0)


@config_app.command("init")
def config_init(
    ctx: typer.Context,
    force: Annotated[bool, typer.Option(help="Overwrite existing config files")] = False,
) -> None:
    """Create watchlist.yaml, sources.yaml, channels.yaml, rules.yaml from the bundled examples."""
    from waldo.config.examples import ExamplesNotFoundError, init_config

    state = _state(ctx)
    try:
        results = init_config(state.paths.config_dir, force=force)
    except ExamplesNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    for r in results:
        note = "  (exists; use --force to overwrite)" if r.action == "kept" else ""
        typer.echo(f"{r.action:11} {r.path}{note}")
    flag = _dir_flag(state)
    typer.echo(
        "\nNext steps:\n"
        f"  1. Edit the watchlist and channels in {state.paths.config_dir}\n"
        "  2. Put secrets in an env file (template: .env.example), chmod 600\n"
        f"  3. waldo{flag} --env-file <file> config validate\n"
        f"  4. waldo{flag} collect --dry-run"
    )


@config_app.command("paths")
def config_paths(ctx: typer.Context) -> None:
    """Show which directories Waldo uses and why."""
    p = _state(ctx).paths
    typer.echo(f"config dir: {p.config_dir}  ({p.config_source})")
    typer.echo(f"data dir:   {p.data_dir}  ({p.data_source})")
    typer.echo(f"database:   {p.db_file}")
    typer.echo(f"lock file:  {p.lock_file}")


# ---------------------------------------------------------------- run


@app.command()
def run(
    ctx: typer.Context,
    once: Annotated[bool, typer.Option(help="Run one cycle and exit (for cron / timers / launchd)")] = False,
) -> None:
    """Run Waldo: one cycle per heartbeat interval until stopped."""
    from waldo.runner import AlreadyRunningError, Runner

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    if sys.stderr.isatty():
        from waldo.banner import print_banner

        print_banner(__version__, [_summary_line(result)])
    try:
        code = Runner(state.paths, result.bundle).run(once=once)
    except AlreadyRunningError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(EXIT_ALREADY_RUNNING) from None
    raise typer.Exit(code)


def _summary_line(result: LoadResult) -> str:
    from waldo.sources import REGISTRY

    b = result.bundle
    assert b is not None
    items = [i for i in b.watchlist.items if i.active]
    sources = [x for x in b.sources.sources if x.active and x.type in REGISTRY]
    channels = [c for c in b.channels.channels if c.active]
    return f"watching {len(items)} products · {len(sources)} sources · {len(channels)} channels"


@app.command()
def version(ctx: typer.Context) -> None:
    """Show the version (and the logo on a terminal)."""
    from waldo.banner import print_banner

    details = []
    state = _state(ctx)
    result = load_config(state.paths.config_dir)
    if result.bundle is not None:
        details.append(_summary_line(result))
    details.append(f"config: {state.paths.config_dir.resolve()}")
    print_banner(__version__, details, stream=sys.stdout)


def _open_db(state: State) -> sqlite3.Connection:
    from waldo.store import connect, migrate

    conn = connect(state.paths.db_file)
    migrate(conn)
    return conn


def _ago(stamp: str | None) -> str:
    if not stamp:
        return "-"
    delta = datetime.now(UTC) - datetime.fromisoformat(stamp)
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return f"{minutes}m ago"
    if minutes < 48 * 60:
        return f"{minutes // 60}h ago"
    return f"{minutes // 1440}d ago"


source_app = typer.Typer(no_args_is_help=True, help="One source: forget what it brought.")
app.add_typer(source_app, name="source")


@source_app.command("reset")
def source_reset(
    ctx: typer.Context,
    source_id: Annotated[str, typer.Argument(help="The source id from sources.yaml")],
    yes: Annotated[bool, typer.Option("--yes", help="Really delete its events")] = False,
) -> None:
    """Delete a source's events; the threats they touched are rebuilt from the other sources, and the
    source's next run reads its history again silently (ADR-068)."""
    from waldo.collect import reset_source

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    if source_id not in {s.id for s in config.sources.sources}:
        typer.echo(f"no source {source_id!r} in sources.yaml", err=True)
        raise typer.Exit(1)
    with closing(_open_db(state)) as conn:
        count = conn.execute("SELECT COUNT(*) FROM events WHERE source_id = ?", (source_id,)).fetchone()[0]
        if not yes:
            typer.echo(f"{source_id}: {count} events would be deleted; add --yes")
            return
        with _locked(state):
            types = {s.id: s.type for s in config.sources.sources}
            events, threats = reset_source(conn, source_id, types, datetime.now(UTC))
            from waldo.pipeline import process

            process(conn, config)
    typer.echo(f"{source_id}: {events} events deleted, {threats} threats rebuilt; its next run starts over")


@app.command()
def demo(
    ctx: typer.Context,
    send: Annotated[
        bool, typer.Option("--send", help="Send them; without it, only list where they would go")
    ] = False,
    channel: Annotated[str | None, typer.Option("--channel", help="Only this channel id")] = None,
    dashboard: Annotated[
        Path | None, typer.Option("--dashboard", help="Write a demo dashboard page here")
    ] = None,
) -> None:
    """Example messages with made-up data (Acme products, CVE-2099-…) to your channels, each kind where
    it would normally go: for screenshots. Delete them afterwards (ADR-076)."""
    from waldo import demo as d
    from waldo.actions import action_row
    from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
    from waldo.notify.channels import SendError, send_discord, send_telegram, send_text
    from waldo.notify.digest import discord_parts, email_text, telegram_parts
    from waldo.notify.render import discord_payload, telegram_payload
    from waldo.reports import _send
    from waldo.runner import make_client

    if dashboard is not None:
        dashboard.write_text(d.dashboard(datetime.now(UTC)), encoding="utf-8")
        typer.echo(f"demo dashboard: {dashboard}")
        return
    config = _load_or_exit(_state(ctx)).bundle
    assert config is not None
    today = date.today()
    found = [t for t in d.targets(config) if channel is None or t.ref.partition(":")[0] == channel]
    for t in found:
        typer.echo(f"{t.kind:8} → {t.ref}")
    if not send:
        typer.echo("\nnothing sent: add --send")
        return
    texts = {"fleet": d.fleet_alert(), "patch": d.patch_tuesday(today)}
    failed = 0
    with make_client() as client:
        for t in found:
            ch_id, _, topic = t.ref.partition(":")
            ch = config.channels.get(ch_id)
            try:
                if t.kind == "finding":
                    msg = d.finding(today)
                    if isinstance(ch, TelegramChannel):
                        actions = action_row(0, config) if ch.actions else None
                        send_telegram(client, ch, telegram_payload(msg, actions=actions), topic=topic or None)
                    elif isinstance(ch, DiscordChannel):
                        payload = discord_payload(msg, username=ch.username, avatar_url=ch.avatar_url or None,
                                                  icon_url=ch.avatar_url or None)  # fmt: skip
                        if ch.uses_bot and ch.actions_role_id:
                            from waldo.discord_bot import components

                            payload["components"] = components([action_row(0, config)])
                        send_discord(client, ch, payload)
                    elif isinstance(ch, EmailChannel | GoogleChatChannel):
                        send_text(client, ch, telegram_payload(msg))
                elif t.kind == "digest":
                    dig = d.digest(today)
                    if isinstance(ch, TelegramChannel):
                        for part in telegram_parts(dig, today):
                            send_telegram(client, ch, {"text": part, "parse_mode": "HTML",
                                                       "link_preview_options": {"is_disabled": True}},
                                          topic=topic or None)  # fmt: skip
                    elif isinstance(ch, DiscordChannel):
                        for part in discord_parts(dig, today):
                            title, _, body = part.partition("\n")
                            embed = {
                                "title": title.strip("*")[:256],
                                "description": body[:4096],
                                "color": 0x7C6FE0,
                            }
                            send_discord(client, ch, {"allowed_mentions": {"parse": []}, "embeds": [embed]})
                    elif isinstance(ch, EmailChannel):
                        send_text(client, ch, {"text": email_text(dig, today)})
                    elif isinstance(ch, GoogleChatChannel):
                        thread = None
                        for part in telegram_parts(dig, today):
                            thread = thread or send_text(client, ch, {"text": part}, reply_to=thread)
                else:
                    _send(client, config, t.ref, texts[t.kind])
                typer.echo(f"sent {t.kind:8} → {t.ref}")
            except SendError as exc:
                failed += 1
                typer.echo(f"FAILED {t.kind} → {t.ref}: {exc}", err=True)
    raise typer.Exit(1 if failed else 0)


@app.command("patch-tuesday")
def patch_tuesday_cmd(
    ctx: typer.Context,
    month: Annotated[str | None, typer.Option("--month", help="YYYY-MM; default: this month")] = None,
    send: Annotated[bool, typer.Option("--send", help="Send it to rules.patch_tuesday.channels now")] = False,
) -> None:
    """Show the Patch Tuesday summary (ADR-075); with --send, send it now."""
    from waldo.notify.channels import SendError
    from waldo.patch_tuesday import release, second_tuesday, text
    from waldo.reports import _send
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    year, mon = (int(x) for x in (month or datetime.now(UTC).strftime("%Y-%m")).split("-"))
    with closing(_open_db(state)) as conn:
        rel = release(conn, config, second_tuesday(year, mon))
    body = text(rel)
    import re

    typer.echo(re.sub(r"<[^>]+>", "", body))
    if not send:
        return
    rules = config.rules.patch_tuesday
    if rules is None:
        typer.echo("no patch_tuesday section in rules.yaml", err=True)
        raise typer.Exit(1)
    with make_client() as client:
        try:
            for ref in rules.channels:
                _send(client, config, ref, body)
                typer.echo(f"sent to {ref}")
        except SendError as exc:
            typer.echo(f"failed: {exc}", err=True)
            raise typer.Exit(1) from None


@app.command("check-sources")
def check_sources(ctx: typer.Context) -> None:
    """Configured sources, whether they are implemented, and their last run."""
    from waldo.collect import interval_of
    from waldo.sources import REGISTRY

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    rows: dict[str, sqlite3.Row] = {}
    if state.paths.db_file.exists():
        with closing(_open_db(state)) as conn:
            rows = {r["source_id"]: r for r in conn.execute("SELECT * FROM sources_state")}
    typer.echo(
        f"{'ID':20} {'TYPE':10} {'TIER':4} {'EVERY':6} {'IMPL':4} {'LAST OK':10} {'ITEMS':6} LAST ERROR"
    )
    for s in result.bundle.sources.sources:
        r = rows.get(s.id)
        every = f"{int(interval_of(s).total_seconds() // 60)}m"
        impl = "yes" if s.type in REGISTRY else "no"
        if not s.active:
            impl = "off"
        last_ok = _ago(r["last_ok_at"]) if r else "-"
        items = str(r["items_last_run"]) if r else "-"
        error = ""
        if r and r["last_error_at"] and (not r["last_ok_at"] or r["last_error_at"] > r["last_ok_at"]):
            error = f"{_ago(r['last_error_at'])}: {(r['last_error'] or '')[:80]}"
        typer.echo(f"{s.id:20} {s.type:10} {s.tier:4} {every:6} {impl:4} {last_ok:10} {items:6} {error}")


@contextmanager
def _locked(state: State) -> Iterator[None]:
    """Hold the database-writer lock. A running service holds it only during a cycle: wait for it."""
    from filelock import FileLock, Timeout

    state.paths.data_dir.mkdir(parents=True, exist_ok=True)
    lock = FileLock(state.paths.work_lock_file)
    try:
        lock.acquire(timeout=0)
    except Timeout:
        typer.echo(f"the service is in a cycle; waiting up to {LOCK_WAIT_S // 60} min for it (Ctrl-C stops)",
                   err=True)  # fmt: skip
        try:
            lock.acquire(timeout=LOCK_WAIT_S)
        except Timeout:
            typer.echo(f"another Waldo process still holds {state.paths.work_lock_file}", err=True)
            raise typer.Exit(EXIT_ALREADY_RUNNING) from None
    try:
        yield
    finally:
        lock.release()


def _print_runs(runs: list[SourceRun], show_all: bool) -> None:
    hidden = Counter(r.status for r in runs if r.status in ("not_implemented", "inactive"))
    typer.echo(f"{'SOURCE':20} {'STATUS':16} {'NEW':>6} {'UPD':>6} {'SAME':>6}  DETAIL")
    for r in runs:
        if r.status in hidden and not show_all:
            continue
        detail = r.error or r.url or ""
        typer.echo(f"{r.source_id:20} {r.status:16} {r.new:>6} {r.updated:>6} {r.unchanged:>6}  {detail}")
        for note in r.notes[:5]:
            typer.echo(f"{'':20} note: {note}")
    if hidden and not show_all:
        parts = [f"{n} {status.replace('_', ' ')}" for status, n in sorted(hidden.items())]
        typer.echo(f"({', '.join(parts)} – not shown, use --all)")


@app.command()
def collect(
    ctx: typer.Context,
    source: Annotated[
        list[str] | None, typer.Option("--source", "-s", help="Only this source id (repeatable)")
    ] = None,
    force: Annotated[bool, typer.Option(help="Ignore intervals, fetch now")] = False,
    dry_run: Annotated[bool, typer.Option(help="Fetch and parse, report changes, write nothing")] = False,
    process_after: Annotated[
        bool, typer.Option("--process/--no-process", help="Correlate, match and score afterwards")
    ] = True,
    show_all: Annotated[
        bool, typer.Option("--all", help="Also list inactive and not implemented sources")
    ] = False,
) -> None:
    """Fetch due sources once, store new or changed events, then process them. Exit 1 if a source failed."""
    from waldo.collect import collect as run_collect
    from waldo.pipeline import process
    from waldo.runner import make_client

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    if source:
        known = {s.id for s in result.bundle.sources.sources}
        unknown = sorted(set(source) - known)
        if unknown:
            raise typer.BadParameter(f"unknown source id(s): {', '.join(unknown)}", param_hint="--source")
    only = set(source) if source else None
    if dry_run:
        with closing(_open_db(state)) as conn, make_client() as client:
            runs = run_collect(conn, client, result.bundle, only=only, force=force, dry_run=True)
        _print_runs(runs, show_all)
        typer.echo("dry run: no events or source state were written")
        raise typer.Exit(1 if any(r.status == "failed" for r in runs) else 0)
    with _locked(state), closing(_open_db(state)) as conn, make_client() as client:
        runs = run_collect(conn, client, result.bundle, only=only, force=force)
        processed = process(conn, result.bundle) if process_after else None
    _print_runs(runs, show_all)
    if processed is not None:
        typer.echo(f"processed: {processed.summary}")
        if processed.origin == "seed":
            typer.echo("history: these findings are marked as seed and will not be notified")
    raise typer.Exit(1 if any(r.status == "failed" for r in runs) else 0)


@app.command("process")
def process_cmd(
    ctx: typer.Context,
    rematch: Annotated[
        bool, typer.Option("--rematch", help="Match every threat again, as after a watchlist edit")
    ] = False,
) -> None:
    """Correlate, match and score stored events again (no network). Use after editing the watchlist."""
    from waldo.pipeline import process

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    with _locked(state), closing(_open_db(state)) as conn:
        processed = process(conn, result.bundle, force_rematch=rematch)
    typer.echo(f"processed: {processed.summary}")


@app.command()
def seed(ctx: typer.Context) -> None:
    """Fetch every source now and mark all resulting findings as seen history (never notified)."""
    from waldo.collect import collect as run_collect
    from waldo.pipeline import process
    from waldo.runner import make_client

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    with _locked(state), closing(_open_db(state)) as conn, make_client() as client:
        runs = run_collect(conn, client, result.bundle, force=True)
        processed = process(conn, result.bundle, force_seed=True)
    _print_runs(runs, show_all=False)
    typer.echo(f"seeded: {processed.summary}")


@app.command()
def findings(
    ctx: typer.Context,
    level: Annotated[str, typer.Option(help="Minimum level: INFO, LOW, MEDIUM, HIGH, CRITICAL")] = "LOW",
    watch: Annotated[str | None, typer.Option(help="Only this watch item id")] = None,
    origin: Annotated[str, typer.Option(help="live, rematch, seed or all")] = "all",
    unmatched: Annotated[bool, typer.Option(help="Include threats that match no watch item")] = False,
    limit: Annotated[int, typer.Option(help="Maximum rows")] = 30,
) -> None:
    """List current findings, highest level first."""
    from waldo.core.models import Level

    try:
        minimum = Level[level.upper()]
    except KeyError:
        raise typer.BadParameter("unknown level", param_hint="--level") from None
    if origin not in ("live", "rematch", "seed", "all"):
        raise typer.BadParameter("must be live, rematch, seed or all", param_hint="--origin")
    state = _state(ctx)
    if not state.paths.db_file.exists():
        typer.echo("no database yet; run: waldo collect", err=True)
        raise typer.Exit(1)
    where = ["f.level >= ?"]
    args: list[object] = [int(minimum)]
    if watch:
        where.append("f.watch_id = ?")
        args.append(watch)
    elif not unmatched:
        where.append("f.watch_id != ''")
    if origin != "all":
        where.append("f.origin = ?")
        args.append(origin)
    sql = (
        # WHERE is built from constant fragments only; values are bound parameters
        "SELECT f.level, f.watch_id, f.threat_key, f.origin, f.state, f.reasons, t.title, t.cvss, t.kev,"  # noqa: S608
        " t.exploit_maturity, m.how FROM findings f JOIN threats t ON t.key = f.threat_key"
        " LEFT JOIN matches m ON m.threat_key = f.threat_key AND m.watch_id = f.watch_id"
        f" WHERE {' AND '.join(where)} ORDER BY f.level DESC, t.published_at DESC LIMIT ?"
    )
    with closing(_open_db(state)) as conn:
        rows = conn.execute(sql, [*args, limit]).fetchall()
        total = conn.execute(
            f"SELECT COUNT(*) FROM findings f WHERE {' AND '.join(where)}",  # noqa: S608
            args,
        ).fetchone()[0]
    for r in rows:
        name = Level(r["level"]).name
        cvss = f"{r['cvss']:.1f}" if r["cvss"] is not None else "-"
        flags = " ".join(
            x
            for x in (
                "KEV" if r["kev"] else "",
                r["exploit_maturity"] if r["exploit_maturity"] != "none" else "",
            )
            if x
        )
        typer.echo(
            f"{LEVEL_ICON[name]} {name:8} {r['threat_key']:18} {r['watch_id'] or '-':16} {r['how'] or '-':7}"
            f" cvss {cvss:4} {flags:18} {r['origin']:7} {r['title'][:70]}"
        )
    typer.echo(f"({len(rows)} of {total} shown; details: waldo explain <id>)")


@app.command()
def explain(ctx: typer.Context, ident: Annotated[str, typer.Argument(help="CVE, GHSA or vendor ID")]) -> None:
    """Everything Waldo knows about one threat and why it was (or was not) reported."""
    import json

    from waldo.core.models import Level

    state = _state(ctx)
    if not state.paths.db_file.exists():
        typer.echo("no database yet; run: waldo collect", err=True)
        raise typer.Exit(1)
    with closing(_open_db(state)) as conn:
        row = conn.execute("SELECT threat_key FROM threat_ids WHERE ident = ?", (ident.strip(),)).fetchone()
        if row is None:
            typer.echo(f"{ident}: not known (yet)", err=True)
            raise typer.Exit(1)
        key = row[0]
        t = conn.execute("SELECT * FROM threats WHERE key = ?", (key,)).fetchone()
        events = conn.execute(
            "SELECT e.source_id, e.url, e.collected_at FROM events e"
            " JOIN event_threats x ON x.event_id = e.id"
            " WHERE x.threat_key = ? ORDER BY e.collected_at",
            (key,),
        ).fetchall()
        refs = conn.execute(
            "SELECT type, url, title FROM refs WHERE threat_key = ? ORDER BY type", (key,)
        ).fetchall()
        matches = conn.execute("SELECT * FROM matches WHERE threat_key = ?", (key,)).fetchall()
        found = conn.execute("SELECT * FROM findings WHERE threat_key = ?", (key,)).fetchall()
    typer.echo(f"{key} – {t['title']}")
    typer.echo(f"  aliases:   {', '.join(json.loads(t['aliases']))}")
    typer.echo(f"  published: {t['published_at'] or '-'}")
    cvss = f"{t['cvss']} ({t['cvss_source']})" if t["cvss"] is not None else "-"
    typer.echo(f"  cvss:      {cvss}   epss: {t['epss'] if t['epss'] is not None else '-'}")
    kev = f"yes, added {t['kev_added_at'][:10]}" if t["kev"] else "no"
    typer.echo(f"  kev:       {kev}{'  ransomware: known' if t['ransomware'] else ''}")
    typer.echo(f"  exploit:   {t['exploit_maturity']}   ssvc exploitation: {t['ssvc_exploitation'] or '-'}")
    if t["summary"]:
        typer.echo(f"  summary:   {t['summary'][:400]}")
    typer.echo("  sources:")
    for e in events:
        typer.echo(f"    {e['source_id']:16} {e['url'] or ''}")
    typer.echo("  references:")
    for r in refs[:20]:
        typer.echo(f"    {r['type']:10} {r['url']}")
    if len(refs) > 20:
        typer.echo(f"    ... {len(refs) - 20} more")
    typer.echo("  matches:" if matches else "  matches:   none (not in the watchlist)")
    for m in matches:
        typer.echo(f"    {m['watch_id']:16} {m['how']:7} {m['evidence']}")
    typer.echo("  findings:" if found else "  findings:  none (rules dropped it)")
    for f in found:
        name = Level(f["level"]).name
        typer.echo(f"    {LEVEL_ICON[name]} {name} for {f['watch_id'] or '(no watch item)'}"
                   f" – state {f['state']}, origin {f['origin']}")  # fmt: skip
        for reason in json.loads(f["reasons"]):
            typer.echo(f"      · {reason}")


def _finding_id(conn: sqlite3.Connection, ident: str, watch: str | None) -> int:
    row = conn.execute("SELECT threat_key FROM threat_ids WHERE ident = ?", (ident.strip(),)).fetchone()
    if row is None:
        typer.echo(f"{ident}: not known (yet)", err=True)
        raise typer.Exit(1)
    sql = "SELECT id, watch_id FROM findings WHERE threat_key = ? AND domain = 'security'"
    args: list[object] = [row[0]]
    if watch:
        sql += " AND watch_id = ?"
        args.append(watch)
    found = conn.execute(sql + " ORDER BY level DESC", args).fetchall()
    if not found:
        typer.echo(
            f"{ident}: no finding (not matched, or dropped by the rules); see: waldo explain {ident}",
            err=True,
        )
        raise typer.Exit(1)
    return int(found[0]["id"])


@app.command()
def preview(
    ctx: typer.Context,
    ident: Annotated[str, typer.Argument(help="CVE, GHSA or vendor ID with a finding")],
    watch: Annotated[str | None, typer.Option(help="Watch item, if the threat matches several")] = None,
    discord: Annotated[
        bool, typer.Option(help="Print the Discord payload instead of the Telegram text")
    ] = False,
) -> None:
    """Show the message Waldo would send for a finding (no secrets or network needed)."""
    import json

    from waldo.notify.message import build_message
    from waldo.notify.render import discord_payload, telegram_text

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    with closing(_open_db(state)) as conn:
        message = build_message(conn, _finding_id(conn, ident, watch), result.bundle)
    if discord:
        typer.echo(json.dumps(discord_payload(message, username="Waldo"), indent=2, ensure_ascii=False))
    else:
        typer.echo(telegram_text(message))


@app.command()
def notify(
    ctx: typer.Context,
    dry_run: Annotated[bool, typer.Option(help="Render pending messages to files, send nothing")] = False,
    history: Annotated[
        bool, typer.Option(help="With --dry-run: also render seed / rematch findings (layout check)")
    ] = False,
    limit: Annotated[int, typer.Option(help="With --dry-run: at most this many messages")] = 50,
) -> None:
    """Route new live findings and send due instant messages now (the run loop does this every cycle)."""
    from waldo.notify.outbox import dry_run as outbox_dry_run
    from waldo.notify.outbox import run_outbox
    from waldo.runner import make_client

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    if dry_run:
        out = state.paths.dryrun_dir / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        with closing(_open_db(state)) as conn:
            report = outbox_dry_run(conn, result.bundle, out, history=history, limit=limit)
        for channel, reason in report.skipped_channels.items():
            typer.echo(f"skipped channel {channel}: {reason}", err=True)
        typer.echo(f"{report.planned} message(s) would be queued; {len(report.files)} file(s) in {out}")
        if history and report.planned > limit:
            typer.echo(f"(rendered the first {limit}, highest level first; see --limit)")
        return
    with _locked(state), closing(_open_db(state)) as conn, make_client() as client:
        report = run_outbox(conn, client, result.bundle)  # logs skipped channels itself
    typer.echo(f"outbox: {report.summary}")
    raise typer.Exit(1 if report.failed else 0)


@app.command()
def digest(
    ctx: typer.Context,
    send: Annotated[
        bool, typer.Option(help="Send the digest now instead of waiting for its schedule")
    ] = False,
    channel: Annotated[
        str | None, typer.Option(help="Only this channel ref, e.g. tg-security:digest")
    ] = None,
    discord: Annotated[bool, typer.Option(help="Show the Discord layout instead of Telegram")] = False,
) -> None:
    """Show what the next digest will contain (default), or send it now with --send."""
    from json import dumps as json_dumps

    from waldo.config.schema import DiscordChannel, TelegramChannel
    from waldo.notify.digest import collect_digest, deliver_digests, due_at, payloads
    from waldo.notify.outbox import OutboxReport, plan, queue
    from waldo.runner import make_client

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    config = result.bundle
    now = datetime.now(UTC)
    with _locked(state), closing(_open_db(state)) as conn:
        queue(conn, plan(conn, config, now, OutboxReport()), now)  # route findings found since the last cycle
        if send:
            with make_client() as client:
                sent = deliver_digests(conn, client, config, now, force=True)
            typer.echo(f"digests sent: {sent}")
            return
        refs = [r[0] for r in conn.execute(
            "SELECT DISTINCT channel_ref FROM notifications WHERE status = 'pending' AND mode = 'digest'"
        )]  # fmt: skip
        if channel:
            refs = [r for r in refs if r == channel]
        if not refs:
            typer.echo("nothing waits for a digest")
            return
        for ref in refs:
            target = config.channels.get(ref.partition(":")[0])
            kind = DiscordChannel if discord else TelegramChannel
            sample = target if isinstance(target, kind) else None
            pending = collect_digest(conn, config, ref)
            due = due_at(config, None, now)
            count = len(pending.entries) + pending.more
            slot = f", last slot {due:%a %d %b %H:%M}" if due else ""
            typer.echo(f"== {ref}: {count} findings; schedule {config.rules.schedule.digest}{slot}")
            if sample is None:
                typer.echo(f"(channel {ref} is not a {kind.__name__}; layout not shown)")
                continue
            for payload in payloads(pending, sample, now.date()):
                if discord:
                    typer.echo(json_dumps(payload, ensure_ascii=False, indent=2))
                else:
                    typer.echo(str(payload["text"]))
                typer.echo("--")


@app.command("test-notify")
def test_notify(
    ctx: typer.Context,
    channel: Annotated[str | None, typer.Option(help="Only this channel id")] = None,
) -> None:
    """Send a sample message to every configured channel (and every Telegram topic) to check the setup."""
    from waldo.actions import action_row
    from waldo.config.schema import DiscordChannel, EmailChannel, GoogleChatChannel, TelegramChannel
    from waldo.core.models import Level
    from waldo.notify.channels import SendError, not_configured, send_discord, send_telegram, send_text
    from waldo.notify.message import Link, Message
    from waldo.notify.render import discord_payload, telegram_payload
    from waldo.runner import make_client

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    sample = Message(
        finding_id=0, key="CVE-2099-0001", level=Level.HIGH, test=True,
        title="Unauthenticated remote code execution in the admin API",
        watch_id="example", watch_name="Example Product (test)",
        what="An unauthenticated attacker can send a crafted request to the admin API and run commands "
             "as the service user. This is example text: Waldo shows the advisory summary here, collapsed.",
        why="affected product: Example Product", reasons=["crown jewel", "CVSS >= 7"],
        cvss="9.8 (cna v3.1)", epss=0.42, epss_percentile=0.97, exploit="poc",
        sla="7d", patch_by=date.today() + timedelta(days=7),
        affected=["Example Product >= 2.0, < 2.4.1", "Example Product >= 3.0, < 3.1.2"],
        fixed_in=["2.4.1", "3.1.2"],
        published=(date.today() - timedelta(days=2)).isoformat(),
        attack="network | no auth | no user action",
        cwe="CWE-94 code injection", tags=["business-critical", "internet-facing"],
        primary=Link("Vendor advisory", "https://example.com/security/advisory"),
        links=[Link("Patch", "https://example.com/download"), Link("CVE", "https://www.cve.org/"),
               Link("NVD", "https://nvd.nist.gov/")],
        exploits=[Link("PoC – github.com/example/poc", "https://github.com/example/poc")], sources=["test"],
    )  # fmt: skip
    failed = 0
    with make_client() as client:
        for ch in result.bundle.channels.channels:
            if channel and ch.id != channel:
                continue
            reason = not_configured(ch)
            if reason:
                typer.echo(f"{ch.id:18} skipped: {reason}")
                continue
            try:
                if isinstance(ch, TelegramChannel):
                    for topic in [*ch.topics] or [""]:
                        send_telegram(
                            client,
                            ch,
                            telegram_payload(
                                sample, actions=action_row(0, result.bundle) if ch.actions else None
                            ),
                            topic=topic or None,
                        )
                        typer.echo(f"{ch.id:18} sent{f' to topic {topic}' if topic else ''}")
                elif isinstance(ch, DiscordChannel):
                    send_discord(
                        client,
                        ch,
                        discord_payload(
                            sample,
                            username=ch.username,
                            avatar_url=ch.avatar_url or None,
                            icon_url=ch.avatar_url or None,
                        ),
                    )
                    typer.echo(f"{ch.id:18} sent")
                elif isinstance(ch, EmailChannel | GoogleChatChannel):
                    send_text(client, ch, telegram_payload(sample))
                    where = f"to {', '.join(ch.to)}" if isinstance(ch, EmailChannel) else "to the space"
                    typer.echo(f"{ch.id:18} sent {where}")
            except SendError as exc:
                failed += 1
                typer.echo(f"{ch.id:18} FAILED: {exc}", err=True)
    raise typer.Exit(1 if failed else 0)


@app.command()
def exploits(
    ctx: typer.Context,
    preview: Annotated[
        str | None, typer.Option(help="Print the post for this CVE instead of the list")
    ] = None,
    discord: Annotated[bool, typer.Option(help="With --preview: the Discord payload")] = False,
    limit: Annotated[int, typer.Option(help="How many CVEs to list")] = 30,
) -> None:
    """New public PoCs seen by the exploit feed: what was posted, and why the rest was not."""
    import json

    from waldo.exploits import build_post, exploit_rows
    from waldo.notify.render import discord_exploit_payload, telegram_exploit_text

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    feed = result.bundle.rules.exploits
    with closing(_open_db(state)) as conn:
        if preview:
            if feed is None:
                typer.echo("the exploit feed is off: add an 'exploits:' section to rules.yaml", err=True)
                raise typer.Exit(1)
            names = {i.id: i.name for i in result.bundle.watchlist.items}
            post = build_post(conn, preview.strip().upper(), feed, "nomi-sec/PoC-in-GitHub", names)
            if not post.repos:
                typer.echo(f"{preview}: no PoC repositories recorded", err=True)
                raise typer.Exit(1)
            if discord:
                typer.echo(
                    json.dumps(discord_exploit_payload(post, username="Waldo"), indent=2, ensure_ascii=False)
                )
            else:
                typer.echo(telegram_exploit_text(post))
            return
        rows = exploit_rows(conn, limit)
    if feed is None:
        typer.echo("note: the exploit feed is off (no 'exploits:' section in rules.yaml)", err=True)
    if not rows:
        typer.echo("no new PoCs recorded yet (the first run only remembers what already exists)")
        return
    for r in rows:
        cvss = f"{r['cvss']:.1f}" if r["cvss"] is not None else "-"
        status = r["posted"] or "-"
        why = (r["reason"] or "").removeprefix("post: ")
        title = (r["title"] or "")[:60]
        kev = "KEV " if r["kev"] else "    "
        typer.echo(
            f"{r['threat_key']:18} repos {r['repos']:<3} ★{r['stars']:<5} cvss {cvss:4} {kev}"
            f"{status:8} {why[:28]:28} {title}"
        )


# ---------------------------------------------------------------- service (ADR-032)

service_app = typer.Typer(
    no_args_is_help=True, help="Run Waldo in the background: launchd on macOS, systemd user unit on Linux."
)
app.add_typer(service_app, name="service")


def _service_spec(state: State) -> tuple[Kind, Spec, Path]:
    from waldo import service

    try:
        kind = service.kind_for_platform()
        executable = service.current_executable()
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    spec = service.Spec(
        executable=executable,
        config_dir=state.paths.config_dir.resolve(),
        data_dir=state.paths.data_dir.resolve(),
        env_file=state.env_file,
        log_dir=service.default_log_dir(kind),
    )
    return kind, spec, service.unit_path(kind)


def _service_drift(state: State) -> list[str] | None:
    """Differences between the installed service file and this invocation; None without a service file."""
    from waldo import service

    try:
        kind = service.kind_for_platform()
        executable = service.current_executable()
    except RuntimeError:
        return None
    path = service.unit_path(kind)
    try:
        args = service.installed_args(kind, path) if path.exists() else None
    except OSError:  # an unreadable home: no service file to compare with
        return None
    if args is None:
        return None
    spec = service.Spec(executable, state.paths.config_dir.resolve(), state.paths.data_dir.resolve(),
                        state.env_file, service.default_log_dir(kind))  # fmt: skip
    return service.drift(args, spec)


def _run_commands(commands: list[list[str]], *, allow_fail_first: bool = False) -> None:
    import subprocess

    from waldo.service import shell

    for i, cmd in enumerate(commands):
        typer.echo(f"$ {shell(cmd)}")
        done = subprocess.run(cmd, check=False)  # noqa: S603 – fixed commands, no shell
        if done.returncode != 0 and not (allow_fail_first and i == 0):
            typer.echo(f"failed with exit code {done.returncode}", err=True)
            raise typer.Exit(1)


@service_app.command("show")
def service_show(ctx: typer.Context) -> None:
    """Print the service file `install` would write, without writing it."""
    from waldo.service import render

    kind, spec, path = _service_spec(_state(ctx))
    typer.echo(f"# {path}")
    typer.echo(render(kind, spec), nl=False)


@service_app.command("install")
def service_install(
    ctx: typer.Context,
    load: Annotated[
        bool, typer.Option(help="Also load and start it (otherwise the commands are printed)")
    ] = False,
) -> None:
    """Write the service file for this machine from the current paths; an existing file is kept as .bak."""
    from waldo.service import load_commands, logs_hint, render, shell

    state = _state(ctx)
    _load_or_exit(state)  # never install a service for a config that does not load
    if state.env_file is None:
        typer.echo("WARNING no --env-file: the service will run without secrets from a file", err=True)
    kind, spec, path = _service_spec(state)
    content = render(kind, spec)
    path.parent.mkdir(parents=True, exist_ok=True)
    spec.log_dir.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_text() == content:
            typer.echo(f"{path} is up to date")
        else:
            backup = path.with_name(path.name + ".bak")
            path.replace(backup)
            typer.echo(f"previous file kept as {backup}")
    if not path.exists():
        path.write_text(content)
        path.chmod(0o600)
        typer.echo(f"wrote {path}")
    typer.echo(f"runs:  {spec.executable}")
    typer.echo(f"config {spec.config_dir} · data {spec.data_dir} · secrets {spec.env_file or '(none)'}")
    commands = load_commands(kind, path)
    if load:
        _run_commands(commands, allow_fail_first=kind == "launchd")
    else:
        typer.echo("load it with:")
        for cmd in commands:
            typer.echo(f"  {shell(cmd)}")
    if kind == "systemd-user":
        typer.echo("keep it running after logout:  loginctl enable-linger $USER")
    typer.echo(f"logs:  {logs_hint(kind, spec)}")


@service_app.command("uninstall")
def service_uninstall(
    ctx: typer.Context,
    unload: Annotated[
        bool, typer.Option(help="Also stop and unload it (otherwise the command is printed)")
    ] = False,
) -> None:
    """Stop using the service: the file is kept as .bak, never deleted."""
    from waldo.service import shell, unload_commands

    kind, _, path = _service_spec(_state(ctx))
    commands = unload_commands(kind)
    if unload:
        _run_commands(commands)
    else:
        typer.echo("unload it with:  " + shell(commands[0]))
    if path.exists():
        backup = path.with_name(path.name + ".bak")
        path.replace(backup)
        typer.echo(f"moved {path} to {backup}")
    else:
        typer.echo(f"{path} does not exist")


@service_app.command("stop")
def service_stop(ctx: typer.Context) -> None:
    """Turn Waldo off: the service stops and stays off after a reboot until `waldo service start`."""
    from waldo.service import stop_commands

    kind, _, path = _service_spec(_state(ctx))
    if not path.exists():
        typer.echo(f"{path} does not exist: nothing to stop", err=True)
        raise typer.Exit(1)
    typer.echo("the service finishes its current cycle first (launchd waits up to 20 s, then kills it)")
    _run_commands(stop_commands(kind), allow_fail_first=kind == "launchd")
    typer.echo("stopped; it stays off after a reboot. Turn it on again with:  waldo service start")


@service_app.command("start")
def service_start(ctx: typer.Context) -> None:
    """Turn Waldo on again after `waldo service stop`."""
    import subprocess

    from waldo.service import start_commands, status_command

    state = _state(ctx)
    kind, _, path = _service_spec(state)
    if not path.exists():
        typer.echo(f"{path} does not exist: install it first with  waldo service install --load", err=True)
        raise typer.Exit(1)
    for line in _service_drift(state) or []:
        typer.echo(f"WARNING service file is out of date – {line} (waldo service install --load)", err=True)
    commands = start_commands(kind, path)
    loaded = subprocess.run(status_command(kind), capture_output=True, check=False).returncode == 0  # noqa: S603
    if kind == "launchd" and loaded:
        commands = commands[:1]  # already loaded: only make sure it is enabled
        typer.echo("the service is already loaded")
    _run_commands(commands)
    typer.echo("started")


@service_app.command("restart")
def service_restart(
    ctx: typer.Context,
    force: Annotated[
        bool, typer.Option("--force", help="Restart even if the service file uses other paths")
    ] = False,
) -> None:
    """Restart the running service, e.g. after updating Waldo or its config."""
    from waldo.service import restart_command

    state = _state(ctx)
    kind, _, _ = _service_spec(state)
    differences = _service_drift(state) or []
    for line in differences:
        typer.echo(f"WARNING service file is out of date – {line}", err=True)
    if differences and not force:
        typer.echo("not restarted: rewrite the file and restart with  waldo service install --load"
                   "  (or restart as it is with --force)", err=True)  # fmt: skip
        raise typer.Exit(1)
    typer.echo("the service finishes its current cycle first (launchd waits up to 20 s, then kills it)")
    _run_commands([restart_command(kind)])


@service_app.command("status")
def service_status(ctx: typer.Context) -> None:
    """Show whether the service is loaded and running (read-only)."""
    import subprocess

    from waldo.service import status_command

    state = _state(ctx)
    kind, _, path = _service_spec(state)
    typer.echo(f"file: {path} ({'present' if path.exists() else 'missing'})")
    for line in _service_drift(state) or []:
        typer.echo(f"out of date – {line} (waldo service install --load)")
    cmd = status_command(kind)
    done = subprocess.run(cmd, check=False, capture_output=True, text=True)  # noqa: S603
    lines = (done.stdout or done.stderr).splitlines()
    wanted = ("state =", "pid =", "last exit code", "Active:", "Main PID:", "Loaded:")
    shown = list(dict.fromkeys(ln.strip() for ln in lines if any(w in ln for w in wanted))) or lines[:5]
    typer.echo("\n".join(shown) if shown else "not loaded")


telegram_app = typer.Typer(no_args_is_help=True, help="Telegram setup helpers.")
app.add_typer(telegram_app, name="telegram")


replay_app = typer.Typer(no_args_is_help=True, help="Record a day of events and replay it without sending.")
app.add_typer(replay_app, name="replay")


def _when(value: str, now: datetime) -> datetime:
    """'24h', '3d' back from now, or an ISO time (UTC when no zone)."""
    if value[:-1].isdigit() and value[-1] in "hd":
        return now - timedelta(**{"hours" if value[-1] == "h" else "days": int(value[:-1])})
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@replay_app.command("export")
def replay_export(
    ctx: typer.Context,
    since: Annotated[str, typer.Option(help="Start: 24h, 2d or an ISO time")] = "24h",
    until: Annotated[str | None, typer.Option(help="End (default now): an ISO time")] = None,
    out: Annotated[
        Path | None, typer.Option(help="Write the events here (.jsonl.gz); without it: count only")
    ] = None,
    releases: Annotated[bool, typer.Option(help="Also release events (they name your stack)")] = False,
) -> None:
    """Events your sources brought in a window, for `waldo replay run` or a regression test (ADR-066)."""
    from waldo.replay import export_events, write

    state = _state(ctx)
    result = _load_or_exit(state)
    assert result.bundle is not None
    now = datetime.now(UTC)
    start, end = _when(since, now), (_when(until, now) if until else now)
    with closing(_open_db(state)) as conn:
        payloads = export_events(conn, result.bundle, start, end, releases=releases)
    known = sum(1 for p in payloads if p.startswith('{"known": true'))
    window = f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC"
    typer.echo(f"{len(payloads)} events ({known} seen before the window) from {window}"
               " (no Wazuh" + (")" if releases else ", no releases)"))  # fmt: skip
    if out is None:
        typer.echo("not written: add --out FILE.jsonl.gz")
        return
    size = write(out, payloads)
    typer.echo(f"wrote {out} ({size / 1024:.0f} KB)")


@replay_app.command("run")
def replay_run(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help="A .jsonl.gz from `waldo replay export`")],
    show: Annotated[int, typer.Option(help="List this many instant messages")] = 20,
) -> None:
    """What this config would have found and sent for those events. Sends nothing, changes nothing."""
    from waldo.replay import load, run

    result = _load_or_exit(_state(ctx))
    assert result.bundle is not None
    events = load(file)
    replayed = run(events, result.bundle, datetime.now(UTC))
    names = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    levels = ", ".join(f"{n} {replayed.findings[n]}" for n in names if replayed.findings[n])
    typer.echo(f"{replayed.events} events ({replayed.known} already known, replayed as history)"
               f" → {replayed.threats} threats → new findings: {levels or 'none'}")  # fmt: skip
    for ref, count in sorted(replayed.per_channel().items()):
        typer.echo(f"  {ref}: {count} message(s)")
    for ref, parts in sorted(replayed.digests.items()):
        typer.echo(f"  {ref} (digest): {len(parts)} part(s)")
    seen: set[str] = set()
    for m in replayed.messages:
        if m.threat_key in seen or len(seen) >= show:
            continue
        seen.add(m.threat_key)
        first = str(m.payload.get("text") or "").split("\n", 1)[0]
        typer.echo(f"  • {m.threat_key}: {_strip_tags(first)[:100]}")


def _strip_tags(text: str) -> str:
    import re

    return re.sub(r"<[^>]+>", "", text)


@telegram_app.command("commands")
def telegram_commands(
    ctx: typer.Context,
    apply: Annotated[bool, typer.Option("--apply", help="Register the list with Telegram")] = False,
) -> None:
    """Show the bot commands; with --apply register them, so typing "/" in the group lists them."""
    from waldo.actions import action_bots
    from waldo.commands import COMMANDS
    from waldo.notify.channels import SendError, telegram_call
    from waldo.runner import make_client

    result = _load_or_exit(_state(ctx))
    assert result.bundle is not None
    for name, text in COMMANDS:
        typer.echo(f"/{name:<10} {text}")
    bots = action_bots(result.bundle)
    if not bots:
        typer.echo("no Telegram channel with actions: true", err=True)
        raise typer.Exit(1)
    if not apply:
        typer.echo(f"\nnot registered: add --apply ({len(bots)} bot(s))")
        return
    body = {"commands": [{"command": n, "description": t} for n, t in COMMANDS]}
    with make_client() as client:
        for token, channels in bots.items():
            for chat in sorted({c.chat_id for c in channels}):
                try:
                    telegram_call(
                        client, token, "setMyCommands", body | {"scope": {"type": "chat", "chat_id": chat}}
                    )
                except SendError as exc:
                    typer.echo(f"chat {chat}: {exc}", err=True)
                    raise typer.Exit(1) from None
                typer.echo(f"registered for chat {chat}")


discord_app = typer.Typer(no_args_is_help=True, help="Discord bot helpers (ADR-071).")
app.add_typer(discord_app, name="discord")


@discord_app.command("commands")
def discord_commands(
    ctx: typer.Context,
    apply: Annotated[bool, typer.Option("--apply", help="Register Waldo's commands for the server")] = False,
) -> None:
    """Show the slash commands; with --apply register them for each bot's server, so typing "/" lists
    them. Without --apply, only shows what the server has now."""
    from waldo.commands import COMMANDS
    from waldo.discord_bot import bots, register_commands
    from waldo.notify.channels import SendError
    from waldo.runner import make_client

    result = _load_or_exit(_state(ctx))
    assert result.bundle is not None
    for name, text in COMMANDS:
        typer.echo(f"/{name:<10} {text}")
    found = bots(result.bundle)
    if not found:
        typer.echo("no Discord channel with bot_token, channel_id and actions_role_id", err=True)
        raise typer.Exit(1)
    with make_client() as client:
        for bot in found:
            channel = bot.channels[0]
            try:
                guild, names = register_commands(client, channel, apply=apply)
            except SendError as exc:
                typer.echo(f"{channel.id}: {exc}", err=True)
                raise typer.Exit(1) from None
            state = "registered" if apply else "now in the server"
            typer.echo(f"\n{channel.id}: server {guild}, {state}: {', '.join(names) or 'none'}")
    if not apply:
        typer.echo("\nnot changed: add --apply")


@telegram_app.command("discover")
def telegram_discover(
    ctx: typer.Context,
    token_env: Annotated[str, typer.Option(help="Env variable that holds the bot token")] = (
        "TELEGRAM_BOT_TOKEN"  # noqa: S107 – a variable name, not a secret
    ),
) -> None:
    """Print chat and topic IDs the bot has seen. First post /start@<bot> in every topic of the group."""
    import os

    from waldo.notify.channels import SendError, telegram_call
    from waldo.runner import make_client

    token = os.environ.get(token_env, "")
    if not token:
        typer.echo(f"{token_env} is not set (use --env-file)", err=True)
        raise typer.Exit(1)
    try:
        with make_client() as client:
            updates = (
                telegram_call(client, token, "getUpdates", {"allowed_updates": ["message"]})["items"] or []
            )
    except SendError as exc:
        typer.echo(f"telegram: {exc}", err=True)
        raise typer.Exit(1) from None
    chats: dict[int, dict[str, object]] = {}
    # while the service runs, its button poller reads the updates first and keeps what it saw
    with closing(_open_db(_state(ctx))) as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = 'telegram.seen'").fetchone()
    for chat_id, info in (json.loads(row[0]) if row else {}).items():
        topics = {int(k): v for k, v in info.get("topics", {}).items()}
        chats[int(chat_id)] = info | {"topics": topics}
    for update in updates:
        msg = update.get("message") or {}
        chat = msg.get("chat") or {}
        if "id" not in chat:
            continue
        entry = chats.setdefault(
            chat["id"],
            {
                "title": chat.get("title") or chat.get("username"),
                "type": chat.get("type"),
                "forum": chat.get("is_forum", False),
                "topics": {},
            },
        )
        thread = msg.get("message_thread_id")
        if thread and msg.get("is_topic_message"):
            created = (
                msg.get("forum_topic_created")
                or (msg.get("reply_to_message") or {}).get("forum_topic_created")
                or {}
            )
            entry["topics"][thread] = created.get("name", "?")  # type: ignore[index]
    if not chats:
        typer.echo(
            "no messages seen yet: add the bot to the group and post /start@<bot_username> in each topic"
        )
        raise typer.Exit(1)
    for chat_id, info in chats.items():
        typer.echo(
            f"chat {chat_id}  {info['title']}  ({info['type']}{', topics on' if info['forum'] else ''})"
        )
        for thread, name in sorted(info["topics"].items()):  # type: ignore[attr-defined]
            typer.echo(f"   topic {thread:<6} {name}")
    typer.echo(
        "\nPut these into your env file: TELEGRAM_CHAT_ID=<chat id>, TG_TOPIC_CRITICAL=<topic id>, ..."
    )


fleet_app = typer.Typer(
    no_args_is_help=True, help="Your Wazuh fleet: exploited CVEs on your hosts (ADR-034)."
)
app.add_typer(fleet_app, name="fleet")


NO_FLEET_DATA = (
    "no fleet data yet: the wazuh source has not completed a run"
    " (waldo collect --source wazuh, or wait for the service's next cycle)"
)


def _fleet_rules(config: ConfigBundle) -> FleetRules:
    from waldo.config.schema import FleetRules

    # the commands work before fleet: is set in rules.yaml, with its defaults
    return config.rules.fleet or FleetRules(channels=["none"])


def _plain(text: str) -> str:
    import html
    import re

    return html.unescape(re.sub(r"<[^>]+>", "", text))


@fleet_app.command("show")
def fleet_show(
    ctx: typer.Context,
    all_cves: Annotated[bool, typer.Option("--all", help="Also CVEs without exploitation signals")] = False,
    limit: Annotated[int, typer.Option(help="Rows to show")] = 30,
) -> None:
    """CVEs on your hosts, the most dangerous first (from the last Wazuh snapshot)."""
    from waldo.fleet import fleet_cves, fleet_stats, signal_text

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with closing(_open_db(state)) as conn:
        if not fleet_stats(conn):
            typer.echo(NO_FLEET_DATA)
            raise typer.Exit(1)
        rows = fleet_cves(conn, _fleet_rules(config), only_signals=not all_cves)
    for item in rows[:limit]:
        signals = signal_text(item.signals) or "–"
        score = f"{item.score:.1f}" if item.score else "–"
        hosts = f"{len(item.hosts)} host" + ("" if len(item.hosts) == 1 else "s")
        typer.echo(f"{item.cve:<17} CVSS {score:<4} {hosts:>9}  {signals}")
        fix = (f"  fixed in {', '.join(item.fixed_in[:2])}" if item.fixed_in
               else "  no fix yet" if item.no_fix else "")  # fmt: skip
        typer.echo(f"{'':17} {', '.join(item.packages)}{fix}")
    if len(rows) > limit:
        typer.echo(f"... {len(rows) - limit} more (--limit)")
    if not rows:
        typer.echo("no CVE on the fleet has an exploitation signal" + ("" if all_cves else " (see --all)"))
    with closing(_open_db(state)) as conn:
        stats = fleet_stats(conn)
    if stats.get("inactive_kernel"):
        typer.echo(
            f"left out: {stats['inactive_kernel']} detections in installed kernels that are not running"
        )
    elif not stats.get("kernels_known"):
        typer.echo("note: running kernels unknown (grant read on wazuh-states-inventory-system-*);"
                   " old installed kernels count too")  # fmt: skip


@fleet_app.command("suggest")
def fleet_suggest(
    ctx: typer.Context,
    min_hosts: Annotated[int | None, typer.Option(help="Only packages on at least this many hosts")] = None,
) -> None:
    """Vulnerable packages on the fleet that no watch item covers, as watchlist YAML. Prints only."""
    from waldo.fleet import fleet_stats, suggestions

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    rules = _fleet_rules(config)
    with closing(_open_db(state)) as conn:
        if not fleet_stats(conn):
            typer.echo(NO_FLEET_DATA)
            raise typer.Exit(1)
        tips = suggestions(conn, config, min_hosts or rules.suggest_min_hosts)
    if not tips:
        typer.echo("nothing to suggest: every vulnerable package on the fleet is covered")
        return
    typer.echo("# review before adding: names come from the OS package manager, aliases may need tuning")
    for tip in tips:
        worst = f", max CVSS {tip.worst:.1f}" if tip.worst else ""
        typer.echo(f"\n# {tip.hosts} hosts, {tip.cves} CVEs{worst}")
        typer.echo(tip.yaml())


@fleet_app.command("digest")
def fleet_digest(
    ctx: typer.Context,
    weekly: Annotated[bool, typer.Option(help="The weekly report (with watchlist suggestions)")] = False,
    send: Annotated[bool, typer.Option(help="Send it now to the fleet channels")] = False,
) -> None:
    """Show the fleet digest (default), or send it now with --send."""
    from waldo.fleet import digest_text, fleet_stats, run_fleet
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    now = datetime.now(UTC)
    kind = "weekly" if weekly else "daily"
    with closing(_open_db(state)) as conn:
        if not fleet_stats(conn):
            typer.echo(NO_FLEET_DATA)
            raise typer.Exit(1)
        if send:
            if config.rules.fleet is None:
                typer.echo("fleet: is not set in rules.yaml – nowhere to send")
                raise typer.Exit(1)
            with _locked(state), make_client() as client:
                report = run_fleet(conn, client, config, now, force=kind)
            typer.echo(f"sent: {', '.join(report.digests) or 'nothing'}; alerts: {report.alerts}")
            raise typer.Exit(0 if kind in report.digests else 1)
        from zoneinfo import ZoneInfo

        tz = ZoneInfo(config.rules.schedule.timezone)
        typer.echo(_plain(digest_text(conn, config, _fleet_rules(config), weekly=weekly,
                                      today=now.astimezone(tz).date())))  # fmt: skip


# ---------------------------------------------------------------- actions, reminders, report (ADR-037/038)


@fleet_app.command("versions")
def fleet_versions(ctx: typer.Context) -> None:
    """Which installed packages Waldo counts as each watch item (ADR-039). Check it once: a wrong
    mapping means wrong verdicts; fix it with match.packages in the watchlist."""
    from waldo.versions import installed

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with closing(_open_db(state)) as conn:
        shown = 0
        for item in config.watchlist.items:
            found = installed(conn, item)
            if not found:
                continue
            shown += 1
            versions = ", ".join(
                f"{i.package} {i.version}" + (f" ({i.hosts})" if i.hosts else "") for i in found[:6]
            )
            more = f" +{len(found) - 6}" if len(found) > 6 else ""
            typer.echo(f"{item.id:<24} {versions}{more}")
    if not shown:
        typer.echo(
            "no installed versions yet: grant read on wazuh-states-inventory-packages-*"
            " or set deployed.version"
        )


@app.command("doctor")
def doctor_cmd(
    ctx: typer.Context,
    offline: Annotated[
        bool, typer.Option("--offline", help="Skip the checks that ask remote services")
    ] = False,
) -> None:
    """What breaks quietly: secrets, tokens, channels, the Wazuh indexer, silent sources, disk (ADR-040).
    Read-only: nothing is changed or sent."""
    from waldo import service
    from waldo.doctor import run_checks
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    try:
        kind = service.kind_for_platform()
        log_dir: Path | None = service.default_log_dir(kind)
    except RuntimeError:
        log_dir = None
    mark = {"ok": "✓", "warn": "!", "fail": "✗"}
    with closing(_open_db(state)) as conn, make_client() as client:
        checks = run_checks(
            conn, client, config, state.paths.data_dir, state.env_file, log_dir, remote=not offline,
            service_drift=_service_drift(state),
        )  # fmt: skip
    for c in checks:
        typer.echo(f"{mark[c.status]} {c.area:<22} {c.text}")
    fails = sum(c.status == "fail" for c in checks)
    warns = sum(c.status == "warn" for c in checks)
    typer.echo(f"\n{len(checks)} checks: {fails} failed, {warns} warnings")
    raise typer.Exit(1 if fails else 0)


@app.command("backup")
def backup_cmd(
    ctx: typer.Context,
    now: Annotated[bool, typer.Option("--now", help="Make a copy now, then prune")] = False,
) -> None:
    """List the database backups (default), or make one now (ADR-041)."""
    from waldo.backup import PREFIX, SUFFIX, run_backup

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    rules = config.rules.backup
    folder = Path(rules.dir).expanduser() if rules.dir else state.paths.data_dir / "backups"
    if now:
        with _locked(state), closing(_open_db(state)) as conn:
            report = run_backup(conn, state.paths.data_dir, rules, datetime.now(UTC), force=True)
        if report.made is None:
            typer.echo("backup failed (see the log)", err=True)
            raise typer.Exit(1)
        typer.echo(
            f"made {report.made}" + (f"; removed {', '.join(report.removed)}" if report.removed else "")
        )
    files = sorted(folder.glob(f"{PREFIX}*{SUFFIX}"))
    for f in files:
        typer.echo(f"{f.name}  {f.stat().st_size / 2**20:.1f} MB")
    total = sum(f.stat().st_size for f in files) / 2**20
    off = "" if rules.enabled else " (daily backups are off: rules.yaml → backup.enabled)"
    typer.echo(f"{len(files)} backups, {total:.0f} MB of {rules.max_mb} MB in {folder}{off}")


db_app = typer.Typer(no_args_is_help=True, help="Database size and housekeeping (ADR-078).")
app.add_typer(db_app, name="db")


def _mb(n: int) -> str:
    return f"{n / 2**20:.1f} MB"


@db_app.command("stats")
def db_stats(ctx: typer.Context) -> None:
    """What takes the space: file size, free pages, uncompressed payloads, the largest tables."""
    from waldo.store.maintenance import stats

    state = _state(ctx)
    with closing(_open_db(state)) as conn:
        info = stats(conn, state.paths.db_file)
    typer.echo(f"file          {_mb(info.file_bytes)} ({state.paths.db_file})")
    typer.echo(f"free pages    {_mb(info.free_bytes)} ({info.free_pages} of {info.pages})")
    typer.echo(f"events        {info.events}, {info.text_payloads} not compressed yet")
    typer.echo(f"threats       {info.oversized} with oversized aliases (ADR-080)")
    for name, size in info.tables[:10]:
        typer.echo(f"  {name:28} {_mb(size)}")
    if info.worth_compacting:
        typer.echo("worth compacting: waldo db compact --yes")


@db_app.command("compact")
def db_compact(
    ctx: typer.Context,
    yes: Annotated[bool, typer.Option("--yes", help="Do it; without it only say what would be done")] = False,
) -> None:
    """Compress old payloads, repair oversized aliases (ADR-080) and return free pages to the disk
    (VACUUM). Waits for a running cycle."""
    from waldo.store.maintenance import compact, stats

    state = _state(ctx)
    with closing(_open_db(state)) as conn:
        info = stats(conn, state.paths.db_file)
    typer.echo(
        f"{_mb(info.file_bytes)} now; {info.text_payloads} payloads to compress,"
        f" {info.oversized} threats to repair, {_mb(info.free_bytes)} free"
    )
    if not yes:
        typer.echo("nothing changed: add --yes to compact (needs free disk about the size of the database)")
        return
    config = _load_or_exit(state).bundle
    assert config is not None
    types = {s.id: s.type for s in config.sources.sources}
    with _locked(state), closing(_open_db(state)) as conn:
        report = compact(conn, state.paths.db_file, source_types=types)
    typer.echo(
        f"compressed {report.packed} payloads, repaired {report.repaired} threats;"
        f" {_mb(report.before)} → {_mb(report.after)}"
    )


@fleet_app.command("probe")
def fleet_probe(ctx: typer.Context) -> None:
    """Ask every deployed.probe now and print the versions (ADR-042)."""
    from waldo.probes import run_probes

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with _locked(state), closing(_open_db(state)) as conn:
        changed = run_probes(conn, config, datetime.now(UTC), force=True)
        rows = conn.execute("SELECT watch_id, version, error FROM item_probes ORDER BY watch_id").fetchall()
    for r in rows:
        mark = "changed" if r["watch_id"] in changed else ""
        typer.echo(f"{r['watch_id']:<24} {r['version'] or '–':<16} {r['error'] or ''} {mark}".rstrip())
    if not rows:
        typer.echo("no item has deployed.probe in the watchlist")


@app.command("exposure")
def exposure_cmd(
    ctx: typer.Context,
    refresh: Annotated[bool, typer.Option("--refresh", help="Look again now (CT, DNS, InternetDB)")] = False,
) -> None:
    """Your internet-facing side, passively: names from Certificate Transparency, their public IPs,
    what Shodan InternetDB knows about them (ADR-044). Nothing is scanned."""
    import json as _json

    from waldo.exposure import run_exposure
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    if config.rules.exposure is None:
        typer.echo("exposure: is not set in rules.yaml (domains to look at)")
        raise typer.Exit(1)
    with closing(_open_db(state)) as conn:
        if refresh:
            with _locked(state), make_client() as client:
                report = run_exposure(conn, client, config, datetime.now(UTC), force=True)
            for note in report.notes if report else ["discovery failed: see the log"]:
                typer.echo(f"note: {note}")
        rows = conn.execute(
            "SELECT i.ip, i.ports, i.vulns, i.tags, group_concat(n.name, ' ') AS names FROM exposure_ips i"
            " JOIN exposure_names n ON n.ip = i.ip WHERE n.seen_at >= ? GROUP BY i.ip"
            " ORDER BY length(i.vulns) DESC, i.ip",
            ((datetime.now(UTC) - timedelta(days=7)).isoformat(),),
        ).fetchall()
        items = conn.execute("SELECT watch_id, places FROM exposure_items ORDER BY watch_id").fetchall()
    for r in rows:
        ports, vulns, tags = _json.loads(r["ports"]), _json.loads(r["vulns"]), _json.loads(r["tags"])
        if not ports and not vulns:
            continue
        names = " ".join(r["names"].split()[:3])
        extra = f"  [{', '.join(tags)}]" if tags else ""
        typer.echo(
            f"{r['ip']:<16} ports {','.join(map(str, ports)) or '–':<22} CVEs {len(vulns):<4} {names}{extra}"
        )
    typer.echo(f"\n{len(rows)} public IPs; internet-facing watch items:")
    for r in items:
        typer.echo(f"  {r['watch_id']:<24} {', '.join(_json.loads(r['places'])[:4])}")


@app.command("sbom")
def sbom_cmd(
    ctx: typer.Context,
    refresh: Annotated[bool, typer.Option("--refresh", help="Read the SBOMs and ask OSV now")] = False,
    all_: Annotated[
        bool, typer.Option("--all", help="Every vulnerable component, not only the top 30")
    ] = False,
) -> None:
    """Software bills of materials (ADR-047): what is inside your applications and images, and which
    components have known vulnerabilities (OSV), strongest signal first."""
    from waldo.runner import make_client
    from waldo.sbom import run_sbom, sbom_findings, source_label, summary, syft_path

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    rules = config.rules.sbom
    if rules is None:
        typer.echo("sbom: is not set in rules.yaml (see config/rules.example.yaml)")
        raise typer.Exit(1)
    now = datetime.now(UTC)
    with closing(_open_db(state)) as conn:
        if refresh:
            with _locked(state), make_client() as client:
                report = run_sbom(conn, client, config, now, force=True)
            if report:
                typer.echo(f"read {report.read}, unchanged {report.unchanged}, failed {len(report.failed)};"
                           f" asked OSV about {report.asked} components;"
                           f" {len(report.alerts)} alerts sent")  # fmt: skip
        docs = conn.execute(
            "SELECT source, subject, generated_at, fetched_at, components, error FROM sbom_documents"
            " ORDER BY source"
        ).fetchall()
        findings = sbom_findings(conn, now)
        info = summary(conn, rules, now)
    if not docs:
        typer.echo(
            "no SBOMs yet: put CycloneDX JSON files in the sbom folder, or set sbom.urls / sbom.images"
        )
        if rules.images and syft_path() is None:
            typer.echo("note: sbom.images needs syft (brew install syft)")
        return
    for d in docs:
        state_ = f"error: {d['error']}" if d["error"] else f"{d['components']} components"
        stale = "  (stale)" if d["source"] in info.stale else ""
        made = (d["generated_at"] or d["fetched_at"])[:10]
        typer.echo(f"{source_label(d['source']):<40} {made}  {state_}{stale}")
    typer.echo(f"\n{info.components} components, {info.vulnerable} with known vulnerabilities,"
               f" {info.strong} attacked / in KEV / exploited")  # fmt: skip
    shown = findings if all_ else findings[:30]
    for f in shown:
        tags = " ".join({"attacked": "🎯", "kev": "KEV", "exploited": "exploited", "epss": "EPSS"}[x]
                        for x in f.signals)  # fmt: skip
        fix = f"→ {f.fixed}" if f.fixed else "no fix yet"
        where = ", ".join(source_label(x) for x in f.sources[:2]) + (" …" if len(f.sources) > 2 else "")
        typer.echo(f"  {f.name} {f.version:<14} {f.cve or f.vuln:<20} {(f.severity or '').lower():<9}"
                   f" {fix:<16} {tags:<14} {where}")  # fmt: skip
    if len(findings) > len(shown):
        typer.echo(f"  … {len(findings) - len(shown)} more (--all)")


@app.command("dashboard")
def dashboard_cmd(
    ctx: typer.Context,
    open_: Annotated[bool, typer.Option("--open", help="Open it in the browser after writing")] = False,
) -> None:
    """Write the management page now (ADR-048): overdue, weekly trends, top risks. The service
    rewrites it once a day and after the weekly report."""
    import subprocess as _sp
    import sys

    from waldo.dashboard import write_dashboard

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with closing(_open_db(state)) as conn, _locked(state):
        path = write_dashboard(conn, config, state.paths.data_dir, datetime.now(UTC))
    typer.echo(f"written: {path}")
    if open_:
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        _sp.run([opener, str(path)], check=False)  # noqa: S603


@app.command("releases")
def releases_cmd(
    ctx: typer.Context,
    check: Annotated[bool, typer.Option("--check", help="Look for new versions now (and send them)")] = False,
    item: Annotated[str | None, typer.Option(help="Every known version of one item")] = None,
) -> None:
    """New versions of watched products and end-of-life warnings (ADR-045)."""
    from waldo.releases import run_releases
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with closing(_open_db(state)) as conn:
        if check:
            with _locked(state), make_client() as client:
                sent = run_releases(conn, client, config, datetime.now(UTC), force=True)
            typer.echo(f"checked; {sent} messages sent")
        query = "SELECT watch_id, version, kind, security, level, sent, seen_at FROM releases"
        if item:
            rows = conn.execute(query + " WHERE watch_id = ?", (item,)).fetchall()
        else:
            rows = conn.execute(query).fetchall()
    from waldo.versions import key as version_key

    def order(r: sqlite3.Row) -> tuple[int, ...]:
        return version_key(r["version"]) or (0,)

    if not item:  # the newest version of each item
        newest: dict[str, sqlite3.Row] = {}
        for r in rows:
            if r["watch_id"] not in newest or order(r) > order(newest[r["watch_id"]]):
                newest[r["watch_id"]] = r
        rows = sorted(newest.values(), key=lambda r: r["watch_id"])
    else:
        rows = sorted(rows, key=order, reverse=True)
    shown = {0: "–", 1: "sent", 2: "weekly"}
    for r in rows:
        tag = "security" if r["security"] else r["kind"]
        line = f"{r['seen_at'][:10]}  {r['watch_id']:<20} {r['version']:<16} {tag:<9} {r['level']:<7}"
        typer.echo(f"{line} {shown[r['sent']]}")
    if not rows:
        typer.echo("no releases yet")


finding_app = typer.Typer(
    no_args_is_help=True, help="Mark a finding done or snoozed (as the Telegram buttons do)."
)
app.add_typer(finding_app, name="finding")


# ---------------------------------------------------------------- watchlist edits (ADR-052)

watch_app = typer.Typer(help="Edit watchlist.yaml: shows a diff, writes only with --apply (with a backup).",
                        no_args_is_help=True)  # fmt: skip
app.add_typer(watch_app, name="watch")


# ---------------------------------------------------------------- leaks (ADR-053)

leaks_app = typer.Typer(
    help="Leaked secrets and internal names: GitHub, your GitLab, your sites. Private output."
)
app.add_typer(leaks_app, name="leaks")


def _leak_line(r: Any) -> str:
    where = f"{r.target}/{r.path}" if r.path else r.target
    what = ", ".join(r.rules) or r.kind
    by = f"  by {r.author}" if r.author else ""
    return f"#{r.id:<5} {r.kind:<8} {r.provider:<7} {where}\n       {what} · {r.detail[:150]}{by}" + (
        f"\n       {r.url}" if r.url else ""
    )


@leaks_app.callback(invoke_without_command=True)
def leaks_list(
    ctx: typer.Context,
    all_: Annotated[bool, typer.Option("--all", help="Mentions too, one line per repository")] = False,
    files: Annotated[bool, typer.Option("--files", help="With --all: every mentioning file")] = False,
    repo: Annotated[str | None, typer.Option(help="Only this repository or project (owner/name)")] = None,
) -> None:
    """Open findings: secrets and exposed files one by one, mentions per repository (--all)."""
    if ctx.invoked_subcommand is not None:
        return
    from waldo.leaks import open_hits

    state = _state(ctx)
    with closing(_open_db(state)) as conn:
        rows = [r for r in open_hits(conn) if repo is None or r.target == repo]
    if not rows:
        typer.echo("no open leak findings (waldo leaks run to check now)")
        return
    serious = [r for r in rows if r.kind != "mention"]
    mentions = [r for r in rows if r.kind == "mention"]
    for r in serious:
        typer.echo(_leak_line(r))
    if not (all_ or repo):
        if mentions:
            typer.echo(f"\n+{len(mentions)} mentions without a secret: waldo leaks --all")
        return
    if files or repo:
        for r in mentions:
            typer.echo(_leak_line(r))
        return
    by_repo: dict[tuple[str, str], list[Any]] = {}
    for r in mentions:
        by_repo.setdefault((r.provider, r.target), []).append(r)
    if mentions:
        typer.echo(f"\nmentions: {len(mentions)} files in {len(by_repo)} repositories"
                   " (--repo owner/name for its files, --files for all)")  # fmt: skip
    for (provider, target), group in sorted(by_repo.items(), key=lambda kv: -len(kv[1])):
        url = f"https://github.com/{target}" if provider == "github" else (group[0].url or "")
        typer.echo(f"{len(group):>5} files  {target}  {url}")


@leaks_app.command("run")
def leaks_run(
    ctx: typer.Context,
    place: Annotated[str, typer.Argument(help="github | gitlab | web | all")] = "all",
    project: Annotated[str | None, typer.Option(help="One GitLab project, e.g. group/name")] = None,
) -> None:
    """Check now and send new findings to leaks.channels."""
    from waldo.leaks import run_leaks
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    if config.rules.leaks is None:
        typer.echo("leaks: is not set in rules.yaml (see config/rules.example.yaml)", err=True)
        raise typer.Exit(1)
    places = ("github", "gitlab", "web") if place == "all" else (place,)
    with _locked(state), closing(_open_db(state)) as conn, make_client() as client:
        if project:
            from waldo.leaks import run_gitlab, store

            gl = config.rules.leaks.gitlab
            if gl is None:
                typer.echo("leaks.gitlab is not set", err=True)
                raise typer.Exit(1)
            hits, notes = run_gitlab(conn, client, gl, state.paths.data_dir, datetime.now(UTC), only=project)
            store(conn, hits, datetime.now(UTC), baseline=False)
            for n in notes:
                typer.echo(n)
            report = None
        else:
            report = run_leaks(conn, client, config, state.paths.data_dir, datetime.now(UTC), force=True,
                               places=places)  # fmt: skip
    if report:
        for n in report.notes:
            typer.echo(n)
        typer.echo(f"{report.new} new findings (waldo leaks)")


@leaks_app.command("scan")
def leaks_scan(
    path: Annotated[Path, typer.Argument(help="A folder or a git repository on this machine")],
) -> None:
    """One-off gitleaks scan of a local folder or clone; printed, not stored, not sent."""
    from waldo.leaks import scan_local

    try:
        hits = scan_local(path.expanduser().resolve())
    except RuntimeError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from None
    for h in hits:
        typer.echo(
            f"{', '.join(h.rules):<28} {h.path}  {h.detail}" + (f"  by {h.author}" if h.author else "")
        )
    typer.echo(f"{len(hits)} findings (values redacted)")


@leaks_app.command("reset")
def leaks_reset(
    ctx: typer.Context,
    place: Annotated[str, typer.Argument(help="github | gitlab | web")],
    yes: Annotated[bool, typer.Option("--yes", help="Really delete")] = False,
) -> None:
    """Forget one place (its findings and progress), e.g. after changing keywords. Asks for --yes."""
    from waldo.leaks import reset

    if place not in ("github", "gitlab", "web"):
        typer.echo("place: github | gitlab | web", err=True)
        raise typer.Exit(1)
    state = _state(ctx)
    with _locked(state), closing(_open_db(state)) as conn:
        if not yes:
            n = conn.execute("SELECT count(*) FROM leak_hits WHERE provider = ?", (place,)).fetchone()[0]
            typer.echo(f"would delete {n} {place} findings and its progress: run again with --yes")
            return
        typer.echo(f"deleted {reset(conn, place)} {place} findings; the next run is a new baseline")


@leaks_app.command("dismiss")
def leaks_dismiss(
    ctx: typer.Context,
    ids: Annotated[list[int] | None, typer.Argument(help="Finding numbers")] = None,
    repo: Annotated[str | None, typer.Option(help="Every finding of this repository (owner/name)")] = None,
    mentions: Annotated[bool, typer.Option("--mentions", help="Every open mention (secrets stay)")] = False,
) -> None:
    """Hide findings for good (false positives, test keys, already rotated, a whole repository).
    Dismissed findings stay dismissed: a new version of the same file does not bring them back."""
    if not ids and not repo and not mentions:
        typer.echo("give finding numbers, --repo owner/name or --mentions", err=True)
        raise typer.Exit(1)
    state = _state(ctx)
    with _locked(state), closing(_open_db(state)) as conn:
        n = 0
        if ids:
            n += conn.executemany("UPDATE leak_hits SET status = 'dismissed' WHERE id = ?",
                                  [(i,) for i in ids]).rowcount  # fmt: skip
        if repo:
            n += conn.execute("UPDATE leak_hits SET status = 'dismissed' WHERE target = ?", (repo,)).rowcount
        if mentions:
            n += conn.execute(
                "UPDATE leak_hits SET status = 'dismissed' WHERE kind = 'mention' AND status != 'dismissed'"
            ).rowcount
    typer.echo(f"dismissed: {n}")


def _watch_change(ctx: typer.Context, change: Callable[[str], str], apply: bool) -> None:
    from waldo.watch import WatchEditError, check, diff, write

    state = _state(ctx)
    path = state.paths.config_dir / "watchlist.yaml"
    old = path.read_text(encoding="utf-8")
    try:
        new = change(old)
    except WatchEditError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from None
    errors = check(state.paths.config_dir, new)
    if errors:
        typer.echo("the change would make the configuration invalid:", err=True)
        for e in errors:
            typer.echo(f"  {e}", err=True)
        raise typer.Exit(1)
    typer.echo(diff(old, new, path), nl=False)
    if not apply:
        typer.echo("\nnot written: run the same command with --apply")
        return
    backup = write(path, new, datetime.now(UTC))
    typer.echo(f"\nwritten; backup: {backup.name}")
    typer.echo(
        "next: waldo process (re-matches stored threats, nothing is re-sent), then waldo service restart"
    )


ApplyOpt = Annotated[bool, typer.Option("--apply", help="Write the change (a backup is kept)")]


@watch_app.command("list")
def watch_list(
    ctx: typer.Context, grep: Annotated[str | None, typer.Argument(help="Filter by id or name")] = None
) -> None:
    """Watch items with their criticality, exposure and where their version comes from."""
    from waldo.versions import installed

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    defaults = config.watchlist.defaults
    with closing(_open_db(state)) as conn:
        for item in config.watchlist.items:
            if grep and grep.lower() not in f"{item.id} {item.name}".lower():
                continue
            versions = installed(conn, item)
            shown = ", ".join(sorted({v.version for v in versions})[:2]) + (" …" if len(versions) > 2 else "")
            off = "" if item.active else "  (off)"
            crit = item.criticality or defaults.criticality
            expo = item.exposure or defaults.exposure
            typer.echo(f"{item.id:<22} {item.name[:26]:<26} {item.category:<9} {crit:<11}"
                       f" {expo:<9} {shown or '–'}{off}")  # fmt: skip


@watch_app.command("add")
def watch_add(
    ctx: typer.Context,
    item_id: Annotated[str, typer.Argument(help="Lowercase id, e.g. grafana")],
    name: Annotated[str | None, typer.Option(help="Display name")] = None,
    category: Annotated[
        str, typer.Option(help="identity|service|os|network|tool|library|saas|desktop")
    ] = "service",
    vendor: Annotated[list[str] | None, typer.Option(help="Vendor as advisories spell it (repeat)")] = None,
    alias: Annotated[list[str] | None, typer.Option(help=r"Regex, e.g. '\bgrafana\b' (repeat)")] = None,
    cpe: Annotated[list[str] | None, typer.Option(help="vendor:product (repeat)")] = None,
    purl: Annotated[list[str] | None, typer.Option(help="pkg:type/namespace/name (repeat)")] = None,
    criticality: Annotated[str | None, typer.Option(help="crown_jewel|high|normal|low")] = None,
    exposure: Annotated[str | None, typer.Option(help="internet|internal|desktop")] = None,
    github: Annotated[str | None, typer.Option(help="owner/repo for release watch")] = None,
    eol: Annotated[str | None, typer.Option(help="endoflife.date slug")] = None,
    version: Annotated[str | None, typer.Option(help="The version you run")] = None,
    suggestion: Annotated[
        str | None, typer.Option(help="Take the item from waldo suggest, by its key")
    ] = None,
    apply: ApplyOpt = False,
) -> None:
    """Add an item, from options or from a suggestion (waldo suggest)."""
    from waldo.watch import WatchEditError, add, from_suggestion, new_item

    if suggestion:
        from waldo.reports import suggest

        state = _state(ctx)
        config = _load_or_exit(state).bundle
        assert config is not None
        with closing(_open_db(state)) as conn:
            tip = next((t for t in suggest(conn, config, datetime.now(UTC)) if t.key == suggestion), None)
        if tip is None:
            typer.echo(f"error: no suggestion with key {suggestion!r}; the keys are the '# key:' lines"
                       " of waldo suggest", err=True)  # fmt: skip
            raise typer.Exit(1)
        try:
            block = from_suggestion(tip.yaml(), item_id)
        except WatchEditError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(1) from None

        def change(text: str) -> str:
            return add(text, block)

    else:
        try:
            block = new_item(item_id, name or item_id, category, vendors=vendor or [], aliases=alias or [],
                             cpes=cpe or [], purls=purl or [], criticality=criticality, exposure=exposure,
                             github=github, eol=eol, version=version)  # fmt: skip
        except WatchEditError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(1) from None

        def change(text: str) -> str:
            return add(text, block)

    _watch_change(ctx, change, apply)


@watch_app.command("off")
def watch_off(ctx: typer.Context, item_id: str, apply: ApplyOpt = False) -> None:
    """Switch an item off (active: false) without deleting it."""
    from waldo.watch import set_active

    _watch_change(ctx, lambda t: set_active(t, item_id, False), apply)


@watch_app.command("on")
def watch_on(ctx: typer.Context, item_id: str, apply: ApplyOpt = False) -> None:
    """Switch an item back on."""
    from waldo.watch import set_active

    _watch_change(ctx, lambda t: set_active(t, item_id, True), apply)


@watch_app.command("remove")
def watch_remove(ctx: typer.Context, item_id: str, apply: ApplyOpt = False) -> None:
    """Delete an item's lines from watchlist.yaml (its findings stay in the database)."""
    from waldo.watch import remove

    _watch_change(ctx, lambda t: remove(t, item_id), apply)


@watch_app.command("set-version")
def watch_set_version(
    ctx: typer.Context,
    item_id: str,
    version: Annotated[str, typer.Argument(help="The version you run; '-' removes it")],
    apply: ApplyOpt = False,
) -> None:
    """Set deployed.version, used when no probe or Wazuh package says otherwise (ADR-039)."""
    from waldo.watch import set_version

    _watch_change(ctx, lambda t: set_version(t, item_id, None if version == "-" else version), apply)


def _act(ctx: typer.Context, verb: str, finding_id: int) -> None:
    from waldo.actions import apply

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    with _locked(state), closing(_open_db(state)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        outcome = apply(conn, config, verb, finding_id, "cli", datetime.now(UTC))
        conn.execute("COMMIT")
    typer.echo(f"#{finding_id}: {outcome.answer}")
    if outcome.row is None:
        raise typer.Exit(1)


@finding_app.command("done")
def finding_done(ctx: typer.Context, finding_id: int) -> None:
    """Handled: no more reminders (the number is the # in the weekly report)."""
    _act(ctx, "done", finding_id)


@finding_app.command("snooze")
def finding_snooze(ctx: typer.Context, finding_id: int) -> None:
    """No reminder for rules.reminders.snooze (7 days by default)."""
    _act(ctx, "snooze", finding_id)


@finding_app.command("undo")
def finding_undo(ctx: typer.Context, finding_id: int) -> None:
    """Undo Done / Snooze, and the mute of its watch item."""
    _act(ctx, "undo", finding_id)


@app.command("mute")
def mute_cmd(
    ctx: typer.Context,
    watch_id: Annotated[str | None, typer.Argument(help="Watch item id; none: list the mutes")] = None,
    days: Annotated[int | None, typer.Option(help="How long (default: rules.reminders.mute)")] = None,
    remove: Annotated[bool, typer.Option("--remove", help="Unmute")] = False,
) -> None:
    """Send a watch item's instant messages below CRITICAL to the digest for a while; list or remove mutes."""
    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    now = datetime.now(UTC)
    with _locked(state), closing(_open_db(state)) as conn:
        if watch_id is None:
            rows = conn.execute("SELECT watch_id, until, by FROM mutes WHERE until > ? ORDER BY until",
                                (now.isoformat(),)).fetchall()  # fmt: skip
            for r in rows:
                typer.echo(f"{r['watch_id']:<28} until {r['until'][:16]}  by {r['by'] or '?'}")
            if not rows:
                typer.echo("nothing is muted")
            return
        if all(i.id != watch_id for i in config.watchlist.items):
            typer.echo(f"no watch item {watch_id!r}", err=True)
            raise typer.Exit(1)
        if remove:
            conn.execute("DELETE FROM mutes WHERE watch_id = ?", (watch_id,))
            typer.echo(f"{watch_id}: unmuted")
            return
        until = now + (timedelta(days=days) if days else config.rules.reminders.mute)
        conn.execute("INSERT INTO mutes (watch_id, until, by, created_at) VALUES (?, ?, 'cli', ?)"
                     " ON CONFLICT(watch_id) DO UPDATE SET until = excluded.until, by = 'cli'",
                     (watch_id, until.isoformat(), now.isoformat()))  # fmt: skip
        typer.echo(f"{watch_id}: below CRITICAL to the digest until {until:%Y-%m-%d %H:%M} UTC")


@app.command("overdue")
def overdue_cmd(
    ctx: typer.Context,
    fleet: Annotated[bool, typer.Option("--fleet", help="CVEs still on the Wazuh fleet instead")] = False,
) -> None:
    """Patches past their deadline (rules.sla or the CISA KEV due date)."""
    from waldo.fleet import overdue_fleet
    from waldo.reports import overdue_findings

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    now = datetime.now(UTC)
    with closing(_open_db(state)) as conn:
        if fleet:
            items = overdue_fleet(conn, config, now)
            for o in items:
                kind = "KEV due" if o.kev else "due"
                typer.echo(f"{o.item.cve:<17} {o.days:>4} days over ({kind} {o.deadline})  "
                           f"{len(o.item.hosts)} hosts  {', '.join(o.item.packages[:2])}")  # fmt: skip
        else:
            rows = overdue_findings(conn, config, now)
            for f in rows:
                kind = "KEV due" if f.kev else "due"
                typer.echo(f"#{f.finding_id:<6} {f.level.name:<8} {f.key:<17} {f.watch_id:<20} "
                           f"{f.days:>4} days over ({kind} {f.deadline})")  # fmt: skip
            items = rows  # type: ignore[assignment]
    if not items:
        typer.echo("nothing is overdue")


@app.command("suggest")
def suggest_cmd(
    ctx: typer.Context,
    dismiss: Annotated[str | None, typer.Option(help="Hide a suggestion for good, by its key")] = None,
    days: Annotated[int, typer.Option(help="How far back exploited products count")] = 30,
) -> None:
    """Products worth adding to the watchlist, as ready YAML. Prints only; nothing is added."""
    from waldo.reports import dismiss as dismiss_key
    from waldo.reports import suggest

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    now = datetime.now(UTC)
    if dismiss:
        with _locked(state), closing(_open_db(state)) as conn:
            dismiss_key(conn, dismiss, now)
        typer.echo(f"dismissed: {dismiss}")
        return
    with closing(_open_db(state)) as conn:
        tips = suggest(conn, config, now, days)
    if not tips:
        typer.echo("nothing to suggest")
        return
    titles = {"fleet": "on your hosts (Wazuh)", "vendor": "your vendors, other products",
              "sbom": "inside your applications (SBOM)",
              "kev": f"exploited in the last {days} days"}  # fmt: skip
    current = None
    for tip in tips:
        if tip.angle != current:
            typer.echo(f"\n# ===== {titles[tip.angle]} =====")
            current = tip.angle
        typer.echo(f"\n# key: {tip.key}")
        typer.echo(tip.yaml())


@app.command("report")
def report_cmd(
    ctx: typer.Context,
    send: Annotated[bool, typer.Option(help="Send it now to rules.weekly_report.channels")] = False,
) -> None:
    """The weekly report: show it (default), or send it now with --send."""
    from zoneinfo import ZoneInfo

    from waldo.reports import report_text, run_weekly_report, suggest, suggestion_parts, to_markdown, week_of
    from waldo.runner import make_client

    state = _state(ctx)
    config = _load_or_exit(state).bundle
    assert config is not None
    now = datetime.now(UTC)
    with closing(_open_db(state)) as conn:
        if send:
            if config.rules.weekly_report is None:
                typer.echo("weekly_report: is not set in rules.yaml – nowhere to send")
                raise typer.Exit(1)
            with _locked(state), make_client() as client:
                ok = run_weekly_report(conn, client, config, now, force=True)
            typer.echo("sent" if ok else "not sent (see the log)")
            raise typer.Exit(0 if ok else 1)
        today = now.astimezone(ZoneInfo(config.rules.schedule.timezone)).date()
        typer.echo(to_markdown(report_text(week_of(conn, config, now), today)))
        for part in suggestion_parts(suggest(conn, config, now)):
            typer.echo("\n" + to_markdown(part))


if __name__ == "__main__":
    app()
