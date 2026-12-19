-- 0014 Release watch and end-of-life warnings (ADR-045)

CREATE TABLE releases (
    watch_id        TEXT NOT NULL,
    version         TEXT NOT NULL,
    kind            TEXT NOT NULL,              -- major | minor | patch
    security        INTEGER NOT NULL DEFAULT 0,
    cves            TEXT NOT NULL DEFAULT '[]',
    url             TEXT,
    published_at    TEXT,
    seen_at         TEXT NOT NULL,
    level           TEXT NOT NULL,
    sent            INTEGER NOT NULL DEFAULT 0, -- 0 not sent (history, filtered) | 1 instant | 2 weekly report
    PRIMARY KEY (watch_id, version)
) WITHOUT ROWID;

CREATE TABLE eol_warnings (
    watch_id        TEXT NOT NULL,
    cycle           TEXT NOT NULL,
    threshold       INTEGER NOT NULL,           -- 90 | 30 | 0 days
    sent_at         TEXT NOT NULL,
    PRIMARY KEY (watch_id, cycle, threshold)
) WITHOUT ROWID;
