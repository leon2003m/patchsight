-- Keep the small host count rows split by date, so seen pagination skips dates
-- arithmetically. All existing consumers sum n and remain independent of date.
ALTER TABLE finding_group_counts ADD COLUMN first_seen TEXT NOT NULL DEFAULT '';
DELETE FROM finding_group_counts;
INSERT INTO finding_group_counts(host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,n,first_seen)
SELECT host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,COUNT(*),first_seen FROM finding_groups
GROUP BY host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,first_seen;
CREATE INDEX finding_groups_seen ON finding_groups(first_seen);
