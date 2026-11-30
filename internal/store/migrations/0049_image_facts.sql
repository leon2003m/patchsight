-- Image facts (docs/SCALE.md, image findings): a container finding is an image
-- finding times the containers that run the digest. The facts are stored once per
-- digest, and one compact row per (scope, CVE) replaces the fan-out of pairs
-- (container_findings, 0044), which made every image scan cost as much as the
-- fleet. Every table here is derived from rows and is changed by signed deltas in
-- the transaction that changes its source (imagefacts.go). VerifyAggregates
-- recomputes all of them from the plain join of containers, image_scans and
-- image_findings.

-- image_findings: the rank columns finding_groups has (virtual: no table rewrite).
-- tier_rank mirrors store.Priority (a test keeps them equal).
ALTER TABLE image_findings ADD COLUMN tier_rank INTEGER GENERATED ALWAYS AS (CASE
        WHEN attack_vector NOT IN ('network','adjacent','local','physical')
          OR impact NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN attack_vector='network' THEN CASE WHEN priv_required NOT IN ('low','high')
          AND (impact IN ('code-exec','auth-bypass','memory-corruption') OR (impact='info-leak' AND severity<>'LOW')) THEN 0 ELSE 1 END
        WHEN impact='info-leak' THEN 1
        WHEN impact IN ('dos','other') THEN 2
        WHEN severity='LOW' THEN 2
        WHEN attack_vector='local' AND impact='privesc' AND severity='MEDIUM' THEN 2
        ELSE 1 END) VIRTUAL;
ALTER TABLE image_findings ADD COLUMN sevrank INTEGER GENERATED ALWAYS AS (CASE severity
        WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) VIRTUAL;
ALTER TABLE image_findings ADD COLUMN impact_rank INTEGER GENERATED ALWAYS AS (CASE impact
        WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
        WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END) VIRTUAL;
ALTER TABLE image_findings ADD COLUMN hasfix INTEGER GENERATED ALWAYS AS (fixed_version<>'') VIRTUAL;

-- the order of the container findings of one digest (the reads of step 2), the
-- package search, and the maintainer-VEX lowered rows
CREATE INDEX image_findings_order ON image_findings(digest, tier_rank, sevrank, remote_unauth DESC, impact_rank, pkg, vuln_id, installed);
CREATE INDEX image_findings_pkg ON image_findings(pkg, digest);
CREATE INDEX image_findings_vexl ON image_findings(digest) WHERE vex_status IN ('not_affected','fixed');
-- the containers of a digest (today a full scan per image scan)
CREATE INDEX containers_digest ON containers(image_digest, host);

-- per digest: its findings counted by everything the page filters on. Only a
-- digest whose last scan succeeded has rows (a failed scan hides its findings).
CREATE TABLE digest_counts (
    digest        TEXT NOT NULL,
    tier_rank     INTEGER NOT NULL,
    sevrank       INTEGER NOT NULL,
    severity      TEXT NOT NULL,
    remote_unauth INTEGER NOT NULL,
    impact        TEXT NOT NULL,
    attack_vector TEXT NOT NULL,
    hasfix        INTEGER NOT NULL,
    n             INTEGER NOT NULL,
    PRIMARY KEY (digest, tier_rank, sevrank, severity, remote_unauth, impact, attack_vector, hasfix)
) WITHOUT ROWID, STRICT;

-- stable small host numbers (the hosts rows are replaced by every snapshot); a
-- number is never reused
CREATE TABLE host_ids (
    name TEXT PRIMARY KEY,
    hid  INTEGER NOT NULL UNIQUE
) STRICT;

-- cve_agg: one row per scope and CVE. sc is '*' (every host, only an All scope
-- reads it) or a tenant id; a host without a tenant is only in '*'. The scalar
-- columns are those of the dim='all' row of cve_summary, recomputed from cells
-- whenever it changes. cells is the exact per-host breakdown (packed: see
-- cells.go): per cell (location, tier, severity rank, fix kind, remote, attack
-- vector, impact) the sorted list of (host number, count). Removal is an exact
-- decrement; no recount is ever needed.
CREATE TABLE cve_agg (
    sc      TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    n       INTEGER NOT NULL,
    hosts   INTEGER NOT NULL,
    t0 INTEGER NOT NULL, t1 INTEGER NOT NULL, t2 INTEGER NOT NULL,
    s0 INTEGER NOT NULL, s1 INTEGER NOT NULL, s2 INTEGER NOT NULL, s3 INTEGER NOT NULL, s4 INTEGER NOT NULL,
    sn0 INTEGER NOT NULL, sn1 INTEGER NOT NULL, sn2 INTEGER NOT NULL, sn3 INTEGER NOT NULL, sn4 INTEGER NOT NULL,
    f0 INTEGER NOT NULL, f1 INTEGER NOT NULL, f2 INTEGER NOT NULL, f3 INTEGER NOT NULL,
    fn0 INTEGER NOT NULL, fn1 INTEGER NOT NULL, fn2 INTEGER NOT NULL, fn3 INTEGER NOT NULL,
    rem     INTEGER NOT NULL,
    wt      INTEGER NOT NULL,
    ws      INTEGER NOT NULL,
    kev     INTEGER NOT NULL,
    ransom  INTEGER NOT NULL,
    epss    REAL NOT NULL,
    epss2   INTEGER NOT NULL,
    ka      INTEGER NOT NULL,
    act     INTEGER NOT NULL,
    cells   BLOB NOT NULL,
    PRIMARY KEY (sc, vuln_id)
) WITHOUT ROWID, STRICT;

-- count_rollup (0044) is now kept by signed deltas; derived tables are refilled
-- in bulk at start-up (ensureVulnSummary)
UPDATE summary_state SET v='stale' WHERE k='vulns';
