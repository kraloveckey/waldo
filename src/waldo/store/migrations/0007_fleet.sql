-- 0007 Wazuh fleet inventory (ADR-034): the latest snapshot from the Wazuh indexer, and alerts sent.

CREATE TABLE fleet_vulns (
    agent_id        TEXT NOT NULL,
    agent_name      TEXT NOT NULL,
    os              TEXT,
    cve             TEXT NOT NULL,
    package         TEXT NOT NULL,
    version         TEXT NOT NULL,
    package_type    TEXT,
    severity        TEXT,
    score           REAL,
    fixed_in        TEXT,                       -- from scanner.condition "Package less than X"
    detected_at     TEXT,
    PRIMARY KEY (agent_id, cve, package, version)
) WITHOUT ROWID;
CREATE INDEX fleet_vulns_cve ON fleet_vulns (cve);

CREATE TABLE fleet_packages (
    agent_id        TEXT NOT NULL,
    agent_name      TEXT NOT NULL,
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    vendor          TEXT,
    package_type    TEXT,
    PRIMARY KEY (agent_id, name, version)
) WITHOUT ROWID;

CREATE TABLE fleet_alerts (
    cve             TEXT NOT NULL,
    signal          TEXT NOT NULL,              -- kev | exploited | weaponized | poc | epss
    created_at      TEXT NOT NULL,
    status          TEXT NOT NULL,              -- pending | sent | seed
    hosts           INTEGER NOT NULL,
    sent_at         TEXT,
    PRIMARY KEY (cve, signal)
) WITHOUT ROWID;
