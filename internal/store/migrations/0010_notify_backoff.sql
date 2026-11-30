-- Retry state of the proposal notification loop, one row per notification
-- target (same keys as notify_cursor). Kept in the database so a restart does
-- not reset the exponential backoff (burst against a down target) and a
-- message is not resent early. A row exists only while the target is failing;
-- a successful delivery deletes it. See internal/proposalnotify.
CREATE TABLE notify_backoff (
    target     TEXT PRIMARY KEY,
    fails      INTEGER NOT NULL,   -- consecutive failures (>= 1)
    next_at    TEXT NOT NULL,      -- no attempt before this time (RFC3339Nano)
    updated_at TEXT NOT NULL
) STRICT;
