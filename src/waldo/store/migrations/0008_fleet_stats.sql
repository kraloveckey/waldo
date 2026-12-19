-- 0008 Fleet at scale (ADR-034 revised): a fleet of a million detections is counted by the indexer,
-- and only the detections of CVEs with a Waldo signal are stored. Totals live in meta fleet.stats.

DROP TABLE IF EXISTS fleet_packages;

CREATE TABLE fleet_package_stats (
    name            TEXT PRIMARY KEY,
    package_type    TEXT,
    hosts           INTEGER NOT NULL,
    cves            INTEGER NOT NULL,
    worst           REAL
) WITHOUT ROWID;
