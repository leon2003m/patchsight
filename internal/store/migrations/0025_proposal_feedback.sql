-- Feedback on a fix proposal from the infra agent (MCP, docs/MCP.md) or a person:
-- the ranking looks wrong, the proposal does not apply, or it is fine. It is a
-- note for the owners and changes NO ranking, state or assessment.
--   verdict: wrong_rank | not_applicable | ok
--   reason:  one paragraph, at most 500 characters, no control characters
-- No foreign key: proposals are never deleted, and the row stays readable if one is.
CREATE TABLE proposal_feedback (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    ts          TEXT NOT NULL,
    verdict     TEXT NOT NULL CHECK (verdict IN ('wrong_rank','not_applicable','ok')),
    reason      TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX proposal_feedback_proposal ON proposal_feedback(proposal_id, id);
