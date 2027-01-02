-- Parked findings (store/park.go): the groups without a fix (fixed_version='' is the fix=none
-- definition) ordered by first_seen, so the parked ones (first_seen before the cutoff) are found
-- by a range scan of this small index, which also holds every column the parked counts read.
-- Only the no-fix groups are in it, so the writes of fixed groups cost nothing.
CREATE INDEX finding_groups_nofix ON finding_groups(first_seen, host, sevrank, tier_rank, ecosystem, attack_vector, impact, severity, remote_unauth) WHERE fixed_version='';
