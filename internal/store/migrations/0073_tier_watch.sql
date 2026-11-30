-- Priority tier "watch": a finding that would be "now" but has no fixed version
-- and is not on the CISA KEV catalog gets tier_rank 3 (store.Priority with the fix
-- and KEV flags; a test keeps the SQL and Go rules equal). tier_rank of finding_groups
-- and image_findings becomes a virtual generated column over the new kev column, so
-- every aggregate keyed by tier_rank follows. The KEV flag of a row is written when
-- the row is written and corrected when the KEV catalogue changes (exploit.go).
-- Derived tables are recomputed here or at start-up (summary_state 'stale').

-- finding_groups is rebuilt (SQLite cannot add a STORED generated column to a table): tier_rank stays
-- STORED, as it was, so that a scan of the groups does not evaluate the rule for every row.
DROP INDEX finding_groups_order;
DROP INDEX finding_groups_counts;
DROP INDEX finding_groups_nofix;
DROP INDEX finding_groups_fix_tier;
DROP INDEX finding_groups_fix_vuln;
DROP INDEX finding_groups_gs;
DROP INDEX finding_groups_pkg;
DROP INDEX finding_groups_seen;
DROP INDEX finding_groups_vrank;
DROP INDEX finding_groups_vuln;
DROP INDEX finding_groups_vulnid;
ALTER TABLE finding_groups RENAME TO finding_groups_old;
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
    vrank           INTEGER NOT NULL DEFAULT 4,
    kev             INTEGER NOT NULL DEFAULT 0, -- the CVE is on the KEV catalogue (kept by refreshTierKEV)
    impact_rank     INTEGER GENERATED ALWAYS AS (CASE impact WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
        WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END) STORED,
    hasfix          INTEGER GENERATED ALWAYS AS (fixed_version<>'') STORED,
    -- tier_rank mirrors store.PriorityFix (0 now, 1 soon, 2 plan, 3 watch; a test keeps them equal)
    tier_rank       INTEGER GENERATED ALWAYS AS (CASE
        WHEN attack_vector='network' AND priv_required NOT IN ('low','high')
          AND (impact IN ('code-exec','auth-bypass','memory-corruption') OR (impact='info-leak' AND severity<>'LOW'))
          THEN (CASE WHEN fixed_version='' AND kev=0 THEN 3 ELSE 0 END)
        WHEN attack_vector NOT IN ('network','adjacent','local','physical')
          OR impact NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN attack_vector='network' THEN 1
        WHEN impact='info-leak' THEN 1
        WHEN impact IN ('dos','other') THEN 2
        WHEN severity='LOW' THEN 2
        WHEN attack_vector='local' AND impact='privesc' AND severity='MEDIUM' THEN 2
        ELSE 1 END) STORED,
    PRIMARY KEY (host, ecosystem, vuln_id, gs, gv)
) STRICT;
INSERT INTO finding_groups(host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,sevrank,binaries,maxfix,vrank,kev)
SELECT host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,sevrank,binaries,maxfix,vrank,EXISTS(SELECT 1 FROM kev WHERE cve=vuln_id)
FROM finding_groups_old;
DROP TABLE finding_groups_old;
CREATE INDEX finding_groups_order ON finding_groups(tier_rank, sevrank, remote_unauth DESC, impact_rank, host, pkg, vuln_id, installed, ecosystem);
CREATE INDEX finding_groups_counts ON finding_groups(host, ecosystem, gs, gv, tier_rank, hasfix, attack_vector, impact, severity, remote_unauth);
CREATE INDEX finding_groups_nofix ON finding_groups(first_seen, host, sevrank, tier_rank, ecosystem, attack_vector, impact, severity, remote_unauth) WHERE fixed_version='';
CREATE INDEX finding_groups_fix_tier ON finding_groups(tier_rank, host, vuln_id, ecosystem, gs, gv, pkg, installed, fixed_version, sevrank, hasfix) WHERE hasfix=1;
CREATE INDEX finding_groups_fix_vuln ON finding_groups(vuln_id, host, tier_rank, ecosystem, gs, gv, pkg, installed, fixed_version, sevrank, hasfix) WHERE hasfix=1;
CREATE INDEX finding_groups_gs ON finding_groups(gs, host, gv);
CREATE INDEX finding_groups_pkg ON finding_groups(pkg, host, installed);
CREATE INDEX finding_groups_seen ON finding_groups(first_seen);
CREATE INDEX finding_groups_vrank ON finding_groups(vrank);
CREATE INDEX finding_groups_vuln ON finding_groups(host, vuln_id);
CREATE INDEX finding_groups_vulnid ON finding_groups(vuln_id, host);
CREATE INDEX finding_groups_kev ON finding_groups(host) WHERE kev=1;

DROP INDEX image_findings_order;
ALTER TABLE image_findings DROP COLUMN tier_rank;
ALTER TABLE image_findings ADD COLUMN kev INTEGER NOT NULL DEFAULT 0;
UPDATE image_findings SET kev=1 WHERE vuln_id IN (SELECT cve FROM kev);
ALTER TABLE image_findings ADD COLUMN tier_rank INTEGER GENERATED ALWAYS AS (CASE
        WHEN attack_vector='network' AND priv_required NOT IN ('low','high')
          AND (impact IN ('code-exec','auth-bypass','memory-corruption') OR (impact='info-leak' AND severity<>'LOW'))
          THEN (CASE WHEN fixed_version='' AND kev=0 THEN 3 ELSE 0 END)
        WHEN attack_vector NOT IN ('network','adjacent','local','physical')
          OR impact NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN attack_vector='network' THEN 1
        WHEN impact='info-leak' THEN 1
        WHEN impact IN ('dos','other') THEN 2
        WHEN severity='LOW' THEN 2
        WHEN attack_vector='local' AND impact='privesc' AND severity='MEDIUM' THEN 2
        ELSE 1 END) VIRTUAL;
CREATE INDEX image_findings_order ON image_findings(digest, tier_rank, sevrank, remote_unauth DESC, impact_rank, pkg, vuln_id, installed);
CREATE INDEX image_findings_kev ON image_findings(digest) WHERE kev=1;

-- Kernel findings of a system container (lxc, ...) are not counted: the group
-- rows of such hosts are rebuilt with the same rule as refreshFindingGroups
-- (HAVING NOT hostKernelGroupSQL). The findings rows stay; the host page lists them apart.
DELETE FROM finding_groups WHERE host IN (SELECT name FROM hosts WHERE virt_container IN ('lxc','lxc-libvirt','systemd-nspawn','openvz'));
INSERT INTO finding_groups(host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,sevrank,binaries,maxfix,kev)
SELECT host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,CAST(substr(rk,1,1) AS INTEGER),bins,mf,EXISTS(SELECT 1 FROM kev WHERE cve=vuln_id)
FROM (SELECT host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,
  MIN(CASE severity WHEN 'CRITICAL' THEN '0' WHEN 'HIGH' THEN '1' WHEN 'MEDIUM' THEN '2' WHEN 'LOW' THEN '3' ELSE '4' END || pkg) AS rk,
  group_concat(pkg, char(10)) AS bins,
  SUM(fixed_version<>'')>0 AS mf
 FROM findings WHERE host IN (SELECT name FROM hosts WHERE virt_container IN ('lxc','lxc-libvirt','systemd-nspawn','openvz'))
 GROUP BY host, ecosystem, vuln_id, gs, gv
 HAVING SUM(CASE WHEN pkg GLOB 'linux-image-[0-9]*' OR pkg GLOB 'linux-image-unsigned-[0-9]*' OR pkg GLOB 'linux-headers-[0-9]*' OR pkg GLOB 'linux-modules-[0-9]*' OR pkg GLOB 'linux-modules-extra-[0-9]*' OR pkg GLOB 'linux-modules-iwlwifi-[0-9]*' OR pkg GLOB 'linux-buildinfo-[0-9]*' OR pkg GLOB 'linux-source-[0-9]*' OR pkg GLOB 'linux-tools-[0-9]*' OR pkg GLOB 'linux-cloud-tools-[0-9]*' OR pkg='linux-libc-dev' OR pkg GLOB 'proxmox-kernel-[0-9]*' OR pkg GLOB 'proxmox-headers-[0-9]*' OR pkg GLOB 'pve-kernel-[0-9]*' OR pkg GLOB 'pve-headers-[0-9]*' THEN 0 ELSE 1 END)>0);

-- derived counts
DELETE FROM finding_group_counts;
INSERT INTO finding_group_counts(host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,n,first_seen)
SELECT host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,COUNT(*),first_seen FROM finding_groups
 GROUP BY host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,first_seen;
UPDATE summary_state SET v='stale' WHERE k='vulns';
DELETE FROM host_rollup;

-- history: a would-be-now life without a fix is "watch" (the KEV catalogue of today decides; there is no KEV history per day)
UPDATE finding_life SET tier_rank=3 WHERE tier_rank=0 AND fixed_version='' AND vuln_id NOT IN (SELECT cve FROM kev);
UPDATE image_life SET tier_rank=3 WHERE tier_rank=0 AND fixed_version='' AND vuln_id NOT IN (SELECT cve FROM kev);
UPDATE daily_counts SET tier_rank=3 WHERE tier_rank=0 AND hasfix=0;
UPDATE daily_host_counts SET tier_rank=3 WHERE tier_rank=0 AND hasfix=0;

-- history: the lives of the kernel groups of system containers leave with their groups.
-- They close as "advisory data changed" (reason 3: not a remediation) now, and the day counter follows.
CREATE TEMP TABLE _sc_gone AS
SELECT l.id, l.host_id FROM finding_life l JOIN hist_hosts h ON h.id = l.host_id
 WHERE l.closed_at IS NULL AND h.name IN (SELECT name FROM hosts WHERE virt_container IN ('lxc','lxc-libvirt','systemd-nspawn','openvz'))
   AND NOT EXISTS (SELECT 1 FROM finding_groups g WHERE g.host = h.name AND g.ecosystem = l.ecosystem AND g.vuln_id = l.vuln_id AND g.gs = l.gs);
UPDATE finding_life SET closed_at = MAX(opened_at, CAST(strftime('%s','now') AS INTEGER)), closed_after = NULL, reason = 3
 WHERE id IN (SELECT id FROM _sc_gone);
INSERT INTO daily_host_activity(day, host_id, db_closed)
 SELECT CAST(strftime('%s','now') AS INTEGER) / 86400, host_id, COUNT(*) FROM _sc_gone GROUP BY host_id
 ON CONFLICT(day, host_id) DO UPDATE SET db_closed = db_closed + excluded.db_closed;
DROP TABLE _sc_gone;
