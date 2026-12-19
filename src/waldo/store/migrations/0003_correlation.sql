-- 0003 correlation, matching and findings support (ARCHITECTURE §4.3, ADR-020).

-- Events are correlated once per content version.
ALTER TABLE events ADD COLUMN correlated_hash TEXT NOT NULL DEFAULT '';

-- One event can concern several threats (a vendor advisory covering five CVEs).
CREATE TABLE event_threats (
    event_id        TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE,
    PRIMARY KEY (event_id, threat_key)
);
CREATE INDEX event_threats_threat ON event_threats(threat_key);

ALTER TABLE threats ADD COLUMN summary TEXT;
ALTER TABLE threats ADD COLUMN published_at TEXT;
ALTER TABLE threats ADD COLUMN ssvc_exploitation TEXT;
ALTER TABLE threats ADD COLUMN matched_at TEXT;          -- NULL: needs a match pass

-- matches gains 'product' (vendor/product text of the advisory); the table is empty before 0003.
DROP TABLE matches;
CREATE TABLE matches (
    threat_key      TEXT NOT NULL REFERENCES threats(key) ON UPDATE CASCADE ON DELETE CASCADE,
    watch_id        TEXT NOT NULL,
    how             TEXT NOT NULL CHECK (how IN ('cpe', 'purl', 'product', 'alias')),
    version_verdict TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (version_verdict IN ('affected', 'not_affected', 'unknown')),
    evidence        TEXT NOT NULL,
    PRIMARY KEY (threat_key, watch_id)
);
CREATE INDEX matches_watch ON matches(watch_id);

-- Where a finding came from: live data, a re-match after a watchlist change, or the first-start seed.
ALTER TABLE findings ADD COLUMN origin TEXT NOT NULL DEFAULT 'live'
    CHECK (origin IN ('live', 'rematch', 'seed'));

CREATE TABLE meta (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL
);
