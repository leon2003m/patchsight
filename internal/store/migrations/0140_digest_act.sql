-- digest_act: the number of act-now findings of each image digest (internal/store/digest_act.go).
-- A finding is act-now when a fix exists and the CVE is on KEV, at the EPSS floor, critical or in
-- the tier "now", and a maintainer VEX statement did not lower it (KEV and EPSS win over the
-- statement). The assessments are not in the number. One row for each digest with at least one
-- such finding. The status of a host (HostStatus.ActNow) used to count them at read time over
-- every container and every finding of its image (3 s at 1.5M findings). Now it multiplies this
-- number by the containers of the host. The row is rewritten with the row of funnel_images (a scan
-- of the digest, a KEV or EPSS change, an EPSS floor change); Store.VerifyAggregates recomputes it.
CREATE TABLE digest_act (
    digest TEXT NOT NULL PRIMARY KEY,
    n      INTEGER NOT NULL
) WITHOUT ROWID, STRICT;

-- the rows are built at start-up with the units of the host packages (ensureFunnelUnits)
UPDATE summary_state SET v='stale' WHERE k='funnel';
