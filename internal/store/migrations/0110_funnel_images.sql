-- funnel_images: the image units of level 1 of the funnel on /vulns (internal/store/funnel_images.go).
-- One row for each image digest that has act-now findings with a fix: the findings whose tier is
-- "now", or whose CVE is on KEV or has an EPSS at the floor. The numbers are those of the digest alone
-- (the same for every container that runs it). The page reads these rows and joins them with the
-- containers of its scope. The rows change when a scan changes the findings of the digest, and for all
-- digests when the KEV or EPSS data or the EPSS floor changes. The exceptions (assessed findings,
-- findings lowered by maintainer VEX) are not in the rows: the page recomputes the digests that hold
-- such a finding. Store.VerifyAggregates recomputes the table from the findings.
CREATE TABLE funnel_images (
    digest TEXT NOT NULL PRIMARY KEY,
    ncve   INTEGER NOT NULL,   -- distinct act-now CVEs
    nfind  INTEGER NOT NULL,   -- act-now findings (one per package and CVE)
    nkev   INTEGER NOT NULL,   -- distinct CVEs of them on KEV
    worst  INTEGER NOT NULL    -- most severe severity rank of them
) WITHOUT ROWID, STRICT;

-- the rows are built at start-up with the units of the host packages (ensureFunnelUnits)
UPDATE summary_state SET v='stale' WHERE k='funnel';
