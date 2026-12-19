-- 0016 Software bills of materials (ADR-047)

-- one row per SBOM: a file in the sbom folder, a URL, or a container image scanned with syft
CREATE TABLE sbom_documents (
    source          TEXT PRIMARY KEY,           -- file:<name> | url:<name> | image:<ref>
    subject         TEXT,                       -- what the SBOM describes (metadata.component)
    generated_at    TEXT,                       -- metadata.timestamp, when the SBOM was made
    fetched_at      TEXT NOT NULL,              -- when Waldo last read it successfully
    checked_at      TEXT NOT NULL,              -- when Waldo last tried
    digest          TEXT,                       -- sha256 of the document: unchanged means skipped
    components      INTEGER NOT NULL DEFAULT 0,
    error           TEXT
);

CREATE TABLE sbom_components (
    source          TEXT NOT NULL REFERENCES sbom_documents(source) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    purl            TEXT NOT NULL DEFAULT '',   -- with the version, '' when the SBOM has none
    type            TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, name, version, purl)
) WITHOUT ROWID;
CREATE INDEX sbom_components_purl ON sbom_components (purl);

-- OSV answers per versioned purl: which advisories affect it
CREATE TABLE sbom_osv (
    purl            TEXT PRIMARY KEY,
    checked_at      TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE sbom_vulns (
    purl            TEXT NOT NULL,
    vuln            TEXT NOT NULL,              -- OSV id (GHSA-…, CVE-…, DEBIAN-…)
    PRIMARY KEY (purl, vuln)
) WITHOUT ROWID;

-- advisory details: fetched once, refreshed weekly
CREATE TABLE osv_vulns (
    id              TEXT PRIMARY KEY,
    aliases         TEXT NOT NULL DEFAULT '[]',
    summary         TEXT,
    severity        TEXT,                       -- CRITICAL | HIGH | MODERATE | LOW, when given
    fixed           TEXT NOT NULL DEFAULT '{}', -- {purl base: first fixed version}
    fetched_at      TEXT NOT NULL
) WITHOUT ROWID;

-- installed versions of watch items found in SBOMs (like fleet_item_versions, hosts = SBOMs)
CREATE TABLE sbom_item_versions (
    watch_id        TEXT NOT NULL,
    package         TEXT NOT NULL,
    version         TEXT NOT NULL,
    hosts           INTEGER NOT NULL,
    PRIMARY KEY (watch_id, package, version)
) WITHOUT ROWID;

-- strong signals already told, once per (component, advisory)
CREATE TABLE sbom_alerts (
    purl            TEXT NOT NULL,
    vuln            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('sent', 'seed', 'failed')),
    PRIMARY KEY (purl, vuln)
) WITHOUT ROWID;
