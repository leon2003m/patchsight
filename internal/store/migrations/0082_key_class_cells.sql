-- Key class cells: the findings of the keyed sorts of /vulns (fix, status, vex, why now) are read
-- class by class, and to know which urgency classes a key class holds, the code scanned every
-- image finding (0.4 to 0.8 s at 800k rows for each class) and every host group (for the list of
-- statuses). These two small tables hold the answer.
--
-- image_class_cells: for each image digest, its findings counted by the urgency class (tier,
-- severity, remote, impact) and by the key columns of the sorts (fix, status, maintainer VEX
-- status). It is a plain function of image_findings, rewritten for a digest in the transaction
-- of every change of its findings (next to image_summary) and removed with the scan.
--
-- finding_group_status: for each host and ecosystem, its finding groups counted by status. It is
-- rewritten with the groups of the host (refreshFindingGroups).
--
-- Store.VerifyAggregates recomputes both from the rows.
CREATE TABLE image_class_cells (
    digest        TEXT NOT NULL REFERENCES image_scans(digest) ON DELETE CASCADE,
    tier_rank     INTEGER NOT NULL,
    sevrank       INTEGER NOT NULL,
    remote_unauth INTEGER NOT NULL,
    impact_rank   INTEGER NOT NULL,
    hasfix        INTEGER NOT NULL,
    status        TEXT NOT NULL,
    vex_status    TEXT NOT NULL,
    n             INTEGER NOT NULL,
    PRIMARY KEY (digest, tier_rank, sevrank, remote_unauth, impact_rank, hasfix, status, vex_status)
) WITHOUT ROWID, STRICT;
INSERT INTO image_class_cells(digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,n)
SELECT digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,COUNT(*) FROM image_findings
GROUP BY digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status;

CREATE TABLE finding_group_status (
    host      TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    status    TEXT NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY (host, ecosystem, status)
) WITHOUT ROWID, STRICT;
INSERT INTO finding_group_status(host,ecosystem,status,n)
SELECT host,ecosystem,status,COUNT(*) FROM finding_groups GROUP BY host,ecosystem,status;
