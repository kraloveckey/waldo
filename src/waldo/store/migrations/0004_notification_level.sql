-- 0004 remember the level a notification was sent at (escalations reply to the previous message).

ALTER TABLE notifications ADD COLUMN level INTEGER NOT NULL DEFAULT 0;
CREATE INDEX notifications_finding ON notifications(finding_id, channel_ref, status);
