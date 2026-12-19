-- 0012 Version probes: the version a service reports about itself over HTTP (ADR-042)

CREATE TABLE item_probes (
    watch_id        TEXT PRIMARY KEY,
    version         TEXT,                       -- NULL: the last probe failed
    checked_at      TEXT NOT NULL,
    error           TEXT
) WITHOUT ROWID;
