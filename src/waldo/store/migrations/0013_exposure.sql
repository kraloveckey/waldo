-- 0013 Internet exposure: names from Certificate Transparency, IPs, Shodan InternetDB (ADR-044)

CREATE TABLE exposure_names (
    name            TEXT NOT NULL,
    ip              TEXT NOT NULL,
    seen_at         TEXT NOT NULL,
    PRIMARY KEY (name, ip)
) WITHOUT ROWID;
CREATE INDEX exposure_names_ip ON exposure_names (ip);

CREATE TABLE exposure_ips (
    ip              TEXT PRIMARY KEY,
    ports           TEXT NOT NULL,              -- JSON lists, as InternetDB returns them
    cpes            TEXT NOT NULL,
    vulns           TEXT NOT NULL,
    tags            TEXT NOT NULL,
    checked_at      TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE exposure_items (
    watch_id        TEXT PRIMARY KEY,
    places          TEXT NOT NULL               -- JSON: host names where the product shows
) WITHOUT ROWID;
