-- Sort side data of /vulns (internal/store/sortdata.go).
--
-- finding_groups.vrank is the rank of the vendor verdict of the group (0 affected,
-- 1 will not fix, 2 deferred, 3 minor, 4 no statement or unknown, 5 not affected).
-- It follows from the host's OS, vendor_verdicts and the group, and is written with
-- the group; a change of the verdicts or of a host's OS rewrites it.
--
-- cve_sort has one row per cve_agg row (scope, CVE): the sorted distinct package
-- names of the CVE in that scope, the first one, their number, and the most urgent
-- vendor or VEX rank of its findings. It is written in the transaction that writes
-- the cve_agg row, and rebuilt after this migration (summary_state is set stale).
ALTER TABLE finding_groups ADD COLUMN vrank INTEGER NOT NULL DEFAULT 4;
CREATE INDEX finding_groups_vrank ON finding_groups(vrank);

CREATE TABLE cve_sort (
    sc      TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    pkgs    TEXT NOT NULL,     -- distinct package names, sorted, one per line
    pkg1    TEXT NOT NULL,     -- the first of them ('' when there is none)
    npk     INTEGER NOT NULL,  -- how many
    vrank   INTEGER NOT NULL,  -- most urgent rank (0 affected ... 5 not affected / fixed)
    PRIMARY KEY (sc, vuln_id)
) WITHOUT ROWID, STRICT;

UPDATE summary_state SET v='stale' WHERE k='vulns';
