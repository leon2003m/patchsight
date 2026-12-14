-- Stored header of /vulns and /fix (docs/SCALE.md section 38).
-- header_gen: one counter for each tenant (key '' = the hosts without a tenant) and one for all hosts (key '*').
-- Every write that refreshes the rollup of a host (refreshRollups) counts the tenant of that host in the same
-- transaction: that is the dirty flag of the tenant.
CREATE TABLE header_gen (
    tenant TEXT    PRIMARY KEY,
    gen    INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- One row for each scope (all hosts, or one set of tenants): the numbers above the tables of the default view.
-- fp is the state of the inputs the row was made from. The row is used only while fp is the same and the clock
-- is before until.
CREATE TABLE header_store (
    scope    TEXT PRIMARY KEY,
    fp       TEXT NOT NULL,
    until    TEXT NOT NULL,
    body     TEXT NOT NULL,
    built_at TEXT NOT NULL
) STRICT, WITHOUT ROWID;
