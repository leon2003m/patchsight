-- Read-path indexes for a 200-host fleet (see internal/perffix).
--
-- gs and gv are the grouping unit of a finding row (source package and its version,
-- the binary package when no source is known), as a generated column so an index can
-- hold them: the grouped counts then run in index order without a sort.
ALTER TABLE findings ADD COLUMN gs TEXT GENERATED ALWAYS AS (CASE WHEN source_name='' THEN pkg ELSE source_name END) VIRTUAL;
ALTER TABLE findings ADD COLUMN gv TEXT GENERATED ALWAYS AS (CASE WHEN source_name='' THEN installed ELSE source_version END) VIRTUAL;
CREATE INDEX findings_group ON findings(host, ecosystem, vuln_id, gs, gv, severity, fixed_version);
-- vulnerable packages per host (overview), covering
CREATE INDEX findings_pkg ON findings(host, ecosystem, pkg, vuln_id, remote_unauth);
-- hosts with a code-execution finding (overview)
CREATE INDEX findings_codeexec ON findings(host, vuln_id, remote_unauth) WHERE impact='code-exec';

-- finding_groups: one row per counting unit of the host findings (host, ecosystem, CVE,
-- source package, source version), holding the representative finding row (highest
-- severity, then smallest package name) and the binary package names of the group.
-- It is kept equal to the findings table by refreshFindingGroups in every transaction
-- that writes findings, so the lists and counts need no per-request grouping.
CREATE TABLE finding_groups (
    host            TEXT NOT NULL,
    ecosystem       TEXT NOT NULL,
    vuln_id         TEXT NOT NULL,
    gs              TEXT NOT NULL,
    gv              TEXT NOT NULL,
    pkg             TEXT NOT NULL,
    installed       TEXT NOT NULL,
    path            TEXT NOT NULL,
    severity        TEXT NOT NULL,
    fixed_version   TEXT NOT NULL,
    status          TEXT NOT NULL,
    title           TEXT NOT NULL,
    url             TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    attack_vector   TEXT NOT NULL,
    priv_required   TEXT NOT NULL,
    user_interaction TEXT NOT NULL,
    impact          TEXT NOT NULL,
    remote_unauth   INTEGER NOT NULL,
    source_name     TEXT NOT NULL,
    source_version  TEXT NOT NULL,
    sevrank         INTEGER NOT NULL,
    binaries        TEXT NOT NULL,   -- package names of the group, one per line (unsorted, may repeat)
    maxfix          INTEGER NOT NULL, -- some binary of the group has a fixed version (the status counts use this, the list the representative)
    -- tier_rank mirrors store.Priority (0 now, 1 soon, 2 plan; a test keeps them equal)
    tier_rank       INTEGER GENERATED ALWAYS AS (CASE
        WHEN attack_vector NOT IN ('network','adjacent','local','physical')
          OR impact NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN attack_vector='network' THEN CASE WHEN priv_required NOT IN ('low','high')
          AND (impact IN ('code-exec','auth-bypass','memory-corruption') OR (impact='info-leak' AND severity<>'LOW')) THEN 0 ELSE 1 END
        WHEN impact='info-leak' THEN 1
        WHEN impact IN ('dos','other') THEN 2
        WHEN severity='LOW' THEN 2
        WHEN attack_vector='local' AND impact='privesc' AND severity='MEDIUM' THEN 2
        ELSE 1 END) STORED,
    impact_rank     INTEGER GENERATED ALWAYS AS (CASE impact WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
        WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END) STORED,
    hasfix          INTEGER GENERATED ALWAYS AS (fixed_version<>'') STORED,
    PRIMARY KEY (host, ecosystem, vuln_id, gs, gv)
) STRICT;
-- the order of /vulns (tier, severity, remote first, impact, host, package, id)
CREATE INDEX finding_groups_order ON finding_groups(tier_rank, sevrank, remote_unauth DESC, impact_rank, host, pkg, vuln_id, installed, ecosystem);
-- the groups of one CVE on a host, and of one kernel source (the assessed and kernel candidate groups)
CREATE INDEX finding_groups_vuln ON finding_groups(host, vuln_id);
CREATE INDEX finding_groups_gs ON finding_groups(gs, host, gv);
-- covering index of the counts
CREATE INDEX finding_groups_counts ON finding_groups(host, ecosystem, gs, gv, tier_rank, hasfix, attack_vector, impact, severity, remote_unauth);
INSERT INTO finding_groups(host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,sevrank,binaries,maxfix)
SELECT host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,CAST(substr(rk,1,1) AS INTEGER),bins,mf
FROM (SELECT host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,
  MIN(CASE severity WHEN 'CRITICAL' THEN '0' WHEN 'HIGH' THEN '1' WHEN 'MEDIUM' THEN '2' WHEN 'LOW' THEN '3' ELSE '4' END || pkg) AS rk,
  group_concat(pkg, char(10)) AS bins,
  SUM(fixed_version<>'')>0 AS mf
 FROM findings GROUP BY host, ecosystem, vuln_id, gs, gv);

-- finding_group_counts: the groups counted by everything the page filters on (a few
-- hundred rows per host), kept equal to finding_groups in the same transactions.
CREATE TABLE finding_group_counts (
    host          TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    sevrank       INTEGER NOT NULL,
    tier_rank     INTEGER NOT NULL,
    hasfix        INTEGER NOT NULL,
    maxfix        INTEGER NOT NULL,
    attack_vector TEXT NOT NULL,
    impact        TEXT NOT NULL,
    remote_unauth INTEGER NOT NULL,
    n             INTEGER NOT NULL
) STRICT;
CREATE INDEX finding_group_counts_host ON finding_group_counts(host);
INSERT INTO finding_group_counts(host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,n)
SELECT host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,COUNT(*) FROM finding_groups
 GROUP BY host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth;

-- the packages of a host and how many are vulnerable (a deb finding names them), the
-- overview charts; assessments are applied when it is read
CREATE TABLE host_pkg_stats (
    host          TEXT PRIMARY KEY,
    packages      INTEGER NOT NULL,
    vuln          INTEGER NOT NULL,
    vuln_remote   INTEGER NOT NULL
) STRICT;
INSERT INTO host_pkg_stats(host,packages,vuln,vuln_remote)
SELECT p.host, COUNT(*), COUNT(vp.pkg), COALESCE(SUM(vp.remote),0)
FROM packages p LEFT JOIN (SELECT host, pkg, MAX(remote_unauth) AS remote FROM findings WHERE ecosystem='deb' GROUP BY host, pkg) vp ON vp.host=p.host AND vp.pkg=p.name
GROUP BY p.host;

-- the kernel packages of a host (store.kernelPkgWhere), a few rows per host
CREATE INDEX packages_kernel ON packages(host, name) WHERE name LIKE 'linux-image-%' OR name LIKE 'proxmox-kernel-%' OR name LIKE 'pve-kernel-%'
   OR name LIKE 'linux-modules-%' OR name LIKE 'linux-headers-%' OR name LIKE 'linux-tools-%' OR name LIKE 'linux-cloud-tools-%'
   OR name LIKE 'linux-buildinfo-%' OR name LIKE 'linux-source-%' OR name LIKE 'proxmox-headers-%' OR name LIKE 'pve-headers-%';
-- the package inventory and the host lookups of one package, index only
CREATE INDEX packages_cover ON packages(host, name, version, source_name);

-- the per-digest severity and code-execution counts, index only
CREATE INDEX image_findings_agg ON image_findings(digest, severity, impact, remote_unauth);
