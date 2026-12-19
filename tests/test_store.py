import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from waldo.store import MigrationError, connect, migrate, schema_version
from waldo.store import db as store_db


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(tmp_path / "w.db")
    yield c
    c.close()


def test_migrate_is_idempotent(conn: sqlite3.Connection) -> None:
    applied = migrate(conn)
    assert applied[0] == "0001_initial.sql" and len(applied) >= 2
    assert migrate(conn) == []
    assert schema_version(conn) == len(applied)
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_changed_migration_is_detected(conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch) -> None:
    migrate(conn)
    original = store_db._available()
    tampered = [(n, name, sql + "\n-- edited") for n, name, sql in original]
    monkeypatch.setattr(store_db, "_available", lambda: tampered)
    with pytest.raises(MigrationError, match="changed after it was applied"):
        migrate(conn)


def test_check_constraints(conn: sqlite3.Connection) -> None:
    migrate(conn)
    with pytest.raises(Exception, match="CHECK"):
        conn.execute(
            "INSERT INTO threats (key, title, exploit_maturity, first_seen, last_changed, fingerprint)"
            " VALUES ('CVE-1', 't', 'bogus', 'x', 'x', 'f')"
        )
