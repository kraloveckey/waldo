-- 0001 initial schema. See docs/ARCHITECTURE.md §4.
-- Timestamps are ISO 8601 UTC strings. JSON columns hold arrays / objects.

CREATE TABLE sources_state (
    source_id       TEXT PRIMARY KEY,
    cursor          TEXT,
    etag            TEXT,
    last_modified   TEXT,
    last_ok_at      TEXT,
    last_error_at   TEXT,
    last_error      TEXT,
    items_last_run  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE events (
    id              TEXT PRIMARY KEY,           -- sha256(source_id + guid)
    source_id       TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('vuln', 'advisory', 'news', 'intel', 'release')),
    title           TEXT NOT NULL,
    url             TEXT,
    published_at    TEXT,
    collected_at    TEXT NOT NULL,
    ids             TEXT NOT NULL DEFAULT '[]', -- CVE / GHSA / vendor IDs
    cpes            TEXT NOT NULL DEFAULT '[]',
    purls           TEXT NOT NULL DEFAULT '[]',
    versions        TEXT NOT NULL DEFAULT '{}',
    summary         TEXT,
    threat_key      TEXT REFERENCES threats(key) ON UPDATE CASCADE
);
CREATE INDEX events_source ON events(source_id, collected_at);
CREATE INDEX events_threat ON events(threat_key);

CREATE TABLE threats (
    key             TEXT PRIMARY KEY,           -- CVE, else GHSA, else vendor ID, else url hash
    aliases         TEXT NOT NULL DEFAULT '[]',
    title           TEXT NOT NULL,
    cvss            REAL,
    cvss_source     TEXT,
    epss            REAL,
    kev             INTEGER NOT NULL DEFAULT 0,
    kev_added_at    TEXT,
    ransomware      INTEGER NOT NULL DEFAULT 0,
    exploit_maturity TEXT NOT NULL DEFAULT 'none'
        CHECK (exploit_maturity IN ('none', 'poc', 'weaponized', 'exploited')),
    first_seen      TEXT NOT NULL,
    last_changed    TEXT NOT NULL,
    fingerprint     TEXT NOT NULL
);

-- Every known identifier points to its threat; used by the correlator (union-find).
CREATE TABLE threat_ids (
    ident           TEXT PRIMARY KEY,
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE
);

CREATE TABLE refs (
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE,
    url             TEXT NOT NULL,              -- normalized
    type            TEXT NOT NULL CHECK (type IN
                        ('advisory', 'patch', 'poc', 'exploit', 'scanner', 'writeup', 'news', 'mitigation', 'other')),
    source_id       TEXT NOT NULL,
    title           TEXT,
    stars           INTEGER,
    verified        INTEGER NOT NULL DEFAULT 0,
    first_seen      TEXT NOT NULL,
    PRIMARY KEY (threat_key, url)
);

CREATE TABLE matches (
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE,
    watch_id        TEXT NOT NULL,
    how             TEXT NOT NULL CHECK (how IN ('cpe', 'purl', 'alias')),
    version_verdict TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (version_verdict IN ('affected', 'not_affected', 'unknown')),
    evidence        TEXT NOT NULL,
    PRIMARY KEY (threat_key, watch_id)
);

CREATE TABLE findings (
    id              INTEGER PRIMARY KEY,
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE,
    watch_id        TEXT NOT NULL,
    domain          TEXT NOT NULL CHECK (domain IN ('security', 'release')),
    level           INTEGER NOT NULL,           -- waldo.config.schema.Level
    reasons         TEXT NOT NULL DEFAULT '[]',
    state           TEXT NOT NULL DEFAULT 'new'
                        CHECK (state IN ('new', 'notified', 'updated', 'acked', 'muted')),
    notified_level  INTEGER,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (threat_key, watch_id, domain)
);

CREATE TABLE notifications (
    id              INTEGER PRIMARY KEY,
    finding_id      INTEGER REFERENCES findings(id) ON DELETE CASCADE,
    channel_ref     TEXT NOT NULL,              -- channel id, optional ":topic"
    mode            TEXT NOT NULL CHECK (mode IN ('instant', 'digest')),
    idempotency_key TEXT NOT NULL UNIQUE,
    status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'sent', 'failed', 'dropped')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_error      TEXT,
    sent_at         TEXT,
    external_id     TEXT,                       -- message id, for replies / threads
    created_at      TEXT NOT NULL
);
CREATE INDEX notifications_due ON notifications(status, next_attempt_at);

CREATE TABLE audit_log (
    id              INTEGER PRIMARY KEY,
    ts              TEXT NOT NULL,
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    object          TEXT,
    details         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_ts ON audit_log(ts);
