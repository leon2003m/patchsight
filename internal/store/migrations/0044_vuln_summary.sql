-- Summary tables of /vulns (docs/SCALE.md). Every table here is derived from rows
-- and is rewritten in the transaction that changes those rows (vulnsummary.go),
-- so a page reads a few index ranges instead of every finding.

-- exact-match lookups of one CVE and the CVE-driven recount of the summary
CREATE INDEX finding_groups_vulnid ON finding_groups(vuln_id, host);
CREATE INDEX image_findings_vuln ON image_findings(vuln_id, digest);

-- container_findings: one row per (container, image finding) of a container with
-- a successful image scan, the fan-out of image_findings over the containers
-- that run the digest. ifid is the rowid of the image finding (details are read
-- from it). tier_rank is the base tier (store.Priority of the row; maintainer VEX
-- and human assessments are applied at read time).
CREATE TABLE container_findings (
    id            INTEGER PRIMARY KEY,
    host          TEXT NOT NULL,
    container     TEXT NOT NULL,
    digest        TEXT NOT NULL,
    repo          TEXT NOT NULL,      -- image repository an assessment is keyed by ('' = cannot be assessed)
    ifid          INTEGER NOT NULL,
    vuln_id       TEXT NOT NULL,
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    sevrank       INTEGER NOT NULL,
    attack_vector TEXT NOT NULL,
    impact        TEXT NOT NULL,
    remote_unauth INTEGER NOT NULL,
    tier_rank     INTEGER NOT NULL,
    impact_rank   INTEGER NOT NULL,
    hasfix        INTEGER NOT NULL
) STRICT;
CREATE INDEX container_findings_order ON container_findings(tier_rank, sevrank, remote_unauth DESC, impact_rank, host, pkg, vuln_id, container, installed);
CREATE INDEX container_findings_vuln ON container_findings(vuln_id, host);
CREATE INDEX container_findings_host ON container_findings(host, vuln_id);
CREATE INDEX container_findings_ifid ON container_findings(ifid);
CREATE INDEX container_findings_digest ON container_findings(digest, host);

-- the pairs counted by everything the page filters on (twin of finding_group_counts)
CREATE TABLE container_finding_counts (
    host          TEXT NOT NULL,
    severity      TEXT NOT NULL,
    sevrank       INTEGER NOT NULL,
    tier_rank     INTEGER NOT NULL,
    hasfix        INTEGER NOT NULL,
    attack_vector TEXT NOT NULL,
    impact        TEXT NOT NULL,
    remote_unauth INTEGER NOT NULL,
    n             INTEGER NOT NULL
) STRICT;
CREATE INDEX container_finding_counts_host ON container_finding_counts(host);

-- cve_summary: one row per CVE and view. sc is '*' (every host, only an All scope
-- reads it) or a tenant id. (dim, val) names the filter the row answers:
--   all,0  no filter            sev,k   severity rank k (0 CRITICAL .. 4 other)
--   fix,0  no fix (any age)     fix,1   with a fix
--   rem,1  remote, no login     loc,0   host findings   loc,1 container findings
--   prio,k tier k (0 now, 1 soon, 2 plan)
-- Counts are of findings (host groups and container pairs); t*, s*, f* are
-- histograms by tier, severity rank and fix kind (0 none, 1 OS package, 2 image,
-- 3 manual), sn* and fn* the same over the tier-now findings, so a few findings
-- can be taken out or moved without a rescan (see vulnlist.go). kev, epss and the
-- act-now flags follow the feeds (exploit.go) and the EPSS floor (SetVEX).
CREATE TABLE cve_summary (
    sc      TEXT NOT NULL,
    dim     TEXT NOT NULL,
    val     INTEGER NOT NULL,
    vuln_id TEXT NOT NULL,
    n       INTEGER NOT NULL,
    hosts   INTEGER NOT NULL,
    t0 INTEGER NOT NULL, t1 INTEGER NOT NULL, t2 INTEGER NOT NULL,
    s0 INTEGER NOT NULL, s1 INTEGER NOT NULL, s2 INTEGER NOT NULL, s3 INTEGER NOT NULL, s4 INTEGER NOT NULL,
    sn0 INTEGER NOT NULL, sn1 INTEGER NOT NULL, sn2 INTEGER NOT NULL, sn3 INTEGER NOT NULL, sn4 INTEGER NOT NULL,
    f0 INTEGER NOT NULL, f1 INTEGER NOT NULL, f2 INTEGER NOT NULL, f3 INTEGER NOT NULL,
    fn0 INTEGER NOT NULL, fn1 INTEGER NOT NULL, fn2 INTEGER NOT NULL, fn3 INTEGER NOT NULL,
    rem     INTEGER NOT NULL,
    wt      INTEGER NOT NULL,   -- worst tier
    ws      INTEGER NOT NULL,   -- worst severity rank
    kev     INTEGER NOT NULL,
    ransom  INTEGER NOT NULL,
    epss    REAL NOT NULL,      -- 0 = no score
    epss2   INTEGER NOT NULL,   -- round(epss*100)
    ka      INTEGER NOT NULL,   -- on KEV or EPSS at or above the floor
    act     INTEGER NOT NULL,   -- ka or some finding in tier now
    PRIMARY KEY (sc, dim, val, vuln_id)
) WITHOUT ROWID, STRICT;
-- the default order of the CVE view
CREATE INDEX cve_summary_order ON cve_summary(sc, dim, val, act DESC, kev DESC, wt, epss2 DESC, ws, hosts DESC, vuln_id);

-- the rows of one CVE (every refresh deletes and rewrites them)
CREATE INDEX cve_summary_vuln ON cve_summary(vuln_id);

-- count_rollup: the count tables rolled up over the hosts of a scope ('*' or a
-- tenant), loc 0 for host groups and 1 for container pairs. A page without a host
-- or search filter counts from these few rows instead of every host's rows.
CREATE TABLE count_rollup (
    sc            TEXT NOT NULL,
    loc           INTEGER NOT NULL,
    severity      TEXT NOT NULL,
    tier_rank     INTEGER NOT NULL,
    hasfix        INTEGER NOT NULL,
    isdeb         INTEGER NOT NULL,
    attack_vector TEXT NOT NULL,
    impact        TEXT NOT NULL,
    remote_unauth INTEGER NOT NULL,
    n             INTEGER NOT NULL,
    PRIMARY KEY (sc, loc, severity, tier_rank, hasfix, isdeb, attack_vector, impact, remote_unauth)
) WITHOUT ROWID, STRICT;
-- the hosts with a tier-now row (the act-now headline)
CREATE INDEX finding_group_counts_tier ON finding_group_counts(tier_rank, host);
CREATE INDEX container_finding_counts_tier ON container_finding_counts(tier_rank, host);

-- state of the derived tables: a stale one is rebuilt from the rows at start-up
CREATE TABLE summary_state (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
) STRICT;
INSERT INTO summary_state(k, v) VALUES ('vulns', 'stale');
