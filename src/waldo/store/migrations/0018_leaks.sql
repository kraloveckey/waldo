-- 0018 Leaked secrets and internal names (ADR-053)

-- one row per finding; the secret value itself is never stored, only where it is and what kind
CREATE TABLE leak_hits (
    id              INTEGER PRIMARY KEY,
    fingerprint     TEXT NOT NULL UNIQUE,       -- provider, place and rule: the same leak is one row
    provider        TEXT NOT NULL CHECK (provider IN ('github', 'gitlab', 'web', 'local')),
    target          TEXT NOT NULL,              -- owner/repo, group/project, host name
    path            TEXT NOT NULL DEFAULT '',   -- file in the repository, or the URL path
    ref             TEXT NOT NULL DEFAULT '',   -- blob sha (GitHub) or commit (GitLab)
    url             TEXT,
    kind            TEXT NOT NULL CHECK (kind IN ('secret', 'mention', 'exposed')),
    rules           TEXT NOT NULL DEFAULT '[]', -- rule ids that fired
    detail          TEXT NOT NULL DEFAULT '',   -- line numbers, masked previews (first characters only)
    keyword         TEXT,
    author          TEXT,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('new', 'sent', 'seed', 'dismissed'))
);
CREATE INDEX leak_hits_status ON leak_hits (status, kind);

-- where each target stands: GitLab projects (last activity scanned), GitHub keywords (last run)
CREATE TABLE leak_targets (
    provider        TEXT NOT NULL,
    target          TEXT NOT NULL,
    cursor          TEXT,
    scanned_at      TEXT,
    error           TEXT,
    PRIMARY KEY (provider, target)
) WITHOUT ROWID;
