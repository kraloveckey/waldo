"""SQLite storage: the single source of truth (ADR-004)."""

from waldo.store.db import MigrationError, connect, migrate, schema_version

__all__ = ["MigrationError", "connect", "migrate", "schema_version"]
