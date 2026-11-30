-- funnel_units: the update units of level 1 of the funnel on /vulns (internal/store/funnel_units.go).
-- One row for each package update on one host that fixes an act-now finding: the groups of the
-- host with a fix whose tier is "now", or whose CVE is on KEV or has an EPSS at the floor. The
-- page used to rebuild the units from the groups for every request (0.7 s on 600k groups).
-- Now it reads these rows. They are rewritten in the transaction of every write to the groups
-- of a host (and for all hosts when the KEV or EPSS data or the EPSS floor changes), and
-- Store.VerifyAggregates recomputes them from the groups. The exception rows (assessed, kernel,
-- orphaned, third-party) are still judged at read time from the members of the unit.
CREATE TABLE funnel_units (
    host      TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    pkg       TEXT NOT NULL,     -- the source package, or 'kernel' for every kernel build of the host
    ver       TEXT NOT NULL,     -- the source version, '' for the kernel unit
    kernel    INTEGER NOT NULL,
    ncve      INTEGER NOT NULL,  -- distinct CVEs of the unit
    worst     INTEGER NOT NULL,  -- most severe severity rank of them
    -- the groups of the unit, one per line, sorted: vuln, gs, gv, severity rank, fixed, installed, kernel family
    members   TEXT NOT NULL,
    PRIMARY KEY (host, ecosystem, pkg, ver)
) WITHOUT ROWID, STRICT;
CREATE INDEX funnel_units_order ON funnel_units(worst, ncve DESC, host, pkg, ecosystem, ver);

-- the rows are built at start-up (ensureFunnelUnits), with the EPSS floor of the running program
INSERT INTO summary_state(k, v) VALUES ('funnel', 'stale');
