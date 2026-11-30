-- The retention prune of closed finding lives picks them by closed_at alone; the
-- only other index on closed_at leads with host_id, so every batch scanned all
-- closed lives. Partial: one entry per closed life, none for open ones.
CREATE INDEX fl_closed ON finding_life(closed_at) WHERE closed_at IS NOT NULL;
