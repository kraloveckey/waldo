-- 0002 store the full normalized event and detect content changes; track fetch attempts.

ALTER TABLE events ADD COLUMN content_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN payload TEXT NOT NULL DEFAULT '{}';      -- Event as JSON
ALTER TABLE events ADD COLUMN updated_at TEXT;                         -- last content change
ALTER TABLE sources_state ADD COLUMN last_attempt_at TEXT;
ALTER TABLE sources_state ADD COLUMN last_url TEXT;                    -- candidate URL that worked
