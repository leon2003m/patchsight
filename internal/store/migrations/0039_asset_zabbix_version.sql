-- External assets (step A): version read from a Zabbix item.
-- version_seen (existing) is the last version parsed from the item. The rest
-- says how fresh it is and why it may be unusable; the matcher decides at
-- recompute time whether the value is still current (an unreachable Zabbix
-- therefore ages the value out by itself).
ALTER TABLE assets ADD COLUMN version_clock TEXT NOT NULL DEFAULT '';    -- RFC3339 time of the item value, '' = none yet
ALTER TABLE assets ADD COLUMN version_problem TEXT NOT NULL DEFAULT '';  -- why the last read gave no version, '' = fine
ALTER TABLE assets ADD COLUMN version_max_age INTEGER NOT NULL DEFAULT 0; -- seconds an item value stays current
ALTER TABLE assets ADD COLUMN version_checked TEXT NOT NULL DEFAULT '';  -- RFC3339 time of the last read attempt
