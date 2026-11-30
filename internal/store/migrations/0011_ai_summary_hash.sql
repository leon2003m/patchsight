-- The AI summary of a proposal belongs to one target set. ai_summary_hash is
-- the proposals.target_hash the text was written for; a summary whose hash is
-- not the current target_hash is never shown and is regenerated (open
-- proposals) -- see Store.SetProposalAISummary and SyncProposals.
ALTER TABLE proposals ADD COLUMN ai_summary_hash TEXT;

-- Targets are frozen once a proposal leaves 'open', so an existing summary of
-- such a proposal still describes its targets. For open proposals it is
-- unknown whether the targets changed after the summary was written (that is
-- the bug this fixes): the hash stays NULL, the old text is hidden and a new
-- one is requested (if the LLM is enabled).
UPDATE proposals SET ai_summary_hash = target_hash WHERE ai_summary IS NOT NULL AND state <> 'open';
