-- When each session was last used, for idle timeouts. Existing sessions
-- count from their creation.
ALTER TABLE authkit.sessions ADD COLUMN last_seen timestamptz;
UPDATE authkit.sessions SET last_seen = created;
ALTER TABLE authkit.sessions ALTER COLUMN last_seen SET NOT NULL;
