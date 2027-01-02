-- Patch history H9: the fleet pages (weekly changes, trends) count host events
-- of one kind inside a time range. Partial indexes keep both reads off the whole
-- table: rollouts by time, and the gap events (few) by start with their end.
CREATE INDEX host_events_rollout ON host_events(at, host_id) WHERE kind = 'rollout';
CREATE INDEX host_events_gaps ON host_events(at, until_at, host_id) WHERE kind LIKE 'gap_%';
-- Hosts with act-now findings per snapshot day (trends page): only the tier-0 rows.
CREATE INDEX dhc_actnow ON daily_host_counts(day, host_id) WHERE tier_rank = 0;
