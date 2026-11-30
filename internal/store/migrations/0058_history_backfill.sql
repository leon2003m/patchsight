-- Patch history H10: package changes rebuilt from past fixes by PatchSight
-- (verified_fixed proposals) are flagged, so the UI can say the times are
-- approximate. 0 = recorded from a real inventory diff, 1 = backfilled.
ALTER TABLE pkg_changes ADD COLUMN backfilled INTEGER NOT NULL DEFAULT 0;

-- The day view counts the backfilled fixes of one day; only closed ones are indexed (few).
CREATE INDEX fl_backfilled_closed ON finding_life(closed_at) WHERE flags & 1 <> 0 AND reason = 1;
