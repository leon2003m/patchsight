-- Fix proposals: Trivy finds fixable CVEs, an admin approves, the re-scan verifies.

-- Zabbix's own timestamp of the dpkg item value (RFC3339Nano UTC, '' = unknown).
-- Verification only trusts package lists recorded after the task finished.
ALTER TABLE hosts ADD COLUMN packages_at TEXT NOT NULL DEFAULT '';

-- One row per fix proposal. State machine (see internal/store/proposals.go):
--   open -> approved -> started -> awaiting_rescan -> verified_fixed | still_vulnerable
--   awaiting_rescan -> rescan_stale (no newer inventory in time) -> verified_fixed | still_vulnerable
--   open -> superseded | dismissed;  approved/started -> failed;  any active state -> dismissed (host gone)
-- No foreign key to hosts (ReplaceSnapshot rewrites that table on every refresh).
CREATE TABLE proposals (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    host             TEXT NOT NULL,
    template         TEXT NOT NULL,        -- Semaphore template that is started on approval
    state            TEXT NOT NULL,
    targets          TEXT NOT NULL,        -- JSON array of the CVEs + packages this proposal fixes
    target_hash      TEXT NOT NULL,
    approval_id      INTEGER NOT NULL DEFAULT 0,
    task_finished_at TEXT NOT NULL DEFAULT '',  -- when the task was seen finished successfully
    reason           TEXT NOT NULL DEFAULT '',  -- why the current state was entered
    ai_summary       TEXT,                      -- optional, display-only, NULL = none
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
) STRICT;
-- At most one active proposal per host.
CREATE UNIQUE INDEX proposals_one_active ON proposals(host)
    WHERE state IN ('open','approved','started','awaiting_rescan','rescan_stale');
CREATE INDEX proposals_approval ON proposals(approval_id) WHERE approval_id > 0;

CREATE TABLE proposal_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    from_state  TEXT NOT NULL,
    to_state    TEXT NOT NULL,
    detail      TEXT NOT NULL
) STRICT;
CREATE INDEX proposal_events_proposal ON proposal_events(proposal_id);
