-- The container list of a host can be missing for a while (the docker item is old, unsupported or
-- unreadable). The containers of the last list stay in this table, marked by stale_since (the time
-- the list was first missing), until the host reports a list again or leaves the inventory. So the
-- counts and lists do not read "fixed" for findings that were only not reported. '' = the list is current.
ALTER TABLE containers ADD COLUMN stale_since TEXT NOT NULL DEFAULT '';
