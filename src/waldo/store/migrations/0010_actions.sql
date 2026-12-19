-- 0010 Actions from Telegram buttons, patch reminders, suggestions (ADR-037, ADR-038)

ALTER TABLE findings ADD COLUMN acked_at TEXT;       -- "Done": state 'acked'
ALTER TABLE findings ADD COLUMN acked_by TEXT;
ALTER TABLE findings ADD COLUMN snooze_until TEXT;   -- no reminder before this time

CREATE TABLE mutes (
    watch_id        TEXT PRIMARY KEY,
    until           TEXT NOT NULL,                   -- instant messages below CRITICAL go to the digest
    by              TEXT,
    created_at      TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE fleet_first_seen (
    cve             TEXT PRIMARY KEY,
    first_seen      TEXT NOT NULL                    -- the patch deadline counts from here
) WITHOUT ROWID;

CREATE TABLE suggestions_dismissed (
    key             TEXT PRIMARY KEY,                -- "fleet:<package>" | "vendor:<vendor>:<product>" | …
    at              TEXT NOT NULL
) WITHOUT ROWID;
