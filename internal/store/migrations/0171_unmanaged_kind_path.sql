-- The fleet-wide list of software outside the package manager (the "Unknown software" page) groups the
-- unmanaged rows by kind and path and counts the hosts. The index serves the grouping, the sort by path and
-- the host list of one row without a sort of the whole table.
CREATE INDEX unmanaged_kind_path ON unmanaged(kind, path, host);
