-- Read-path indexes (no data change).
--
-- proposal_list(state, updated_at): the host status counts of the active and the
-- recently verified-fixed proposals; proposal_list(host, id): the newest
-- proposal of a host (failed rollout flag). They replace the single-column
-- indexes of 0047, whose columns they lead with.
DROP INDEX IF EXISTS proposal_list_state;
DROP INDEX IF EXISTS proposal_list_host;
CREATE INDEX proposal_list_state_updated ON proposal_list(state, updated_at);
CREATE INDEX proposal_list_host_id ON proposal_list(host, id);

-- host_events: the gap and gone/returned events of the date-D history read. The
-- predicate is the exact list of that query, so the planner uses the index; those
-- kinds are rare, so it costs the write path next to nothing.
CREATE INDEX host_events_host_gap ON host_events(host_id, at) WHERE kind IN ('gap_inventory','gap_scan','gone','returned');
