-- Contextual assessment, part 1 (docs/ASSESSMENT.md): does this CVE really affect
-- this host? VEX-like states, facts with expiry, and chat events.

-- Append-only history of assessments per (host, vuln_id); the current one is the
-- row with the highest id. No foreign key to hosts (ReplaceSnapshot rewrites it).
--   state:         affected | not_affected | under_investigation
--   justification: CISA VEX justification, only for not_affected
--   expires_at:    'YYYY-MM-DDTHH:MM:SSZ' for not_affected, '' otherwise
--   facts:         JSON array of the fact keys the assessment relies on
--   source:        human | system (part 2 adds its own value for the local AI)
--   reason:        why a system row was written ("fact X changed"), '' for a human row
CREATE TABLE assessments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host          TEXT NOT NULL,
    vuln_id       TEXT NOT NULL,
    state         TEXT NOT NULL,
    justification TEXT NOT NULL DEFAULT '',
    note          TEXT NOT NULL DEFAULT '',
    actor         TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL DEFAULT '',
    facts         TEXT NOT NULL DEFAULT '[]',
    source        TEXT NOT NULL DEFAULT 'human',
    reason        TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX assessments_current ON assessments(host, vuln_id, id);

-- A short statement about a host ("gitlab.public_repos" = "false"). Current
-- value only; changes and revocations are in the audit log.
CREATE TABLE host_facts (
    host         TEXT NOT NULL,
    key          TEXT NOT NULL,
    value        TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT 'human',
    confirmed_by TEXT NOT NULL,
    confirmed_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    PRIMARY KEY (host, key)
) STRICT;

-- Chat events: an assessment was saved, or reopened by the system. Delivered by
-- the proposal notification loop (internal/proposalnotify), with a cursor per
-- target like proposal_events (a separate id sequence needs a separate cursor).
CREATE TABLE assessment_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT NOT NULL,
    kind          TEXT NOT NULL,          -- assessed | reopened
    host          TEXT NOT NULL,
    vuln_id       TEXT NOT NULL,
    state         TEXT NOT NULL,
    justification TEXT NOT NULL DEFAULT '',
    actor         TEXT NOT NULL,
    note          TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE assessment_cursor (
    target     TEXT PRIMARY KEY,
    event_id   INTEGER NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
