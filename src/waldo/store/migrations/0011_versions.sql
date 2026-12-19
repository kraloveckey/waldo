-- 0011 Installed versions from the Wazuh package inventory (ADR-039)

CREATE TABLE fleet_package_versions (
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    hosts           INTEGER NOT NULL,
    PRIMARY KEY (name, version)
) WITHOUT ROWID;

CREATE TABLE fleet_item_versions (
    watch_id        TEXT NOT NULL,
    package         TEXT NOT NULL,
    version         TEXT NOT NULL,
    hosts           INTEGER NOT NULL,
    PRIMARY KEY (watch_id, package, version)
) WITHOUT ROWID;
