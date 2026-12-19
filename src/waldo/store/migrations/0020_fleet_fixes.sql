-- Fixed versions from OSV for fleet detections Wazuh gave no fix for (ADR-070).
CREATE TABLE fleet_fixes (
    cve             TEXT NOT NULL,
    package         TEXT NOT NULL,
    version         TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('fixed', 'unfixed', 'unknown')),
    fixed           TEXT,                       -- first fixed version, when state = 'fixed'
    advisory        TEXT,                       -- OSV id the answer came from
    checked_at      TEXT NOT NULL,
    PRIMARY KEY (cve, package, version)
) WITHOUT ROWID;
