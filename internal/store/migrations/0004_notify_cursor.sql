-- Delivery cursor of the proposal notification loop: one row per notification
-- target (e.g. "matrix"), pointing at the last proposal_events.id that target
-- has been handed. A new target starts at the current max id (no flood of old
-- history); see internal/proposalnotify.
CREATE TABLE notify_cursor (
    target     TEXT PRIMARY KEY,
    event_id   INTEGER NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
