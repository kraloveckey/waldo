-- 0015 Attacked now: CVEs that honeypots see exploited (ADR-046)

CREATE TABLE attack_signals (
    cve             TEXT PRIMARY KEY,
    attacks         INTEGER NOT NULL,
    sources         INTEGER NOT NULL,
    last_seen       TEXT NOT NULL,
    status          TEXT,
    url             TEXT,
    fetched_at      TEXT NOT NULL
) WITHOUT ROWID;
