-- digest_act_cve: the CVE ids of the act-now findings of each image digest (internal/store/digest_act.go).
-- It lists what digest_act counts, so the fleet status (ActNowFleetScoped) counts the distinct act-now CVEs of
-- the images from this small table, not from a pass over every finding of every scanned image. It is
-- rewritten together with digest_act.
CREATE TABLE digest_act_cve (
    digest  TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    PRIMARY KEY (digest, vuln_id)
) WITHOUT ROWID, STRICT;

-- the rows are built at start-up with the units of the host packages (ensureFunnelUnits)
UPDATE summary_state SET v='stale' WHERE k='funnel';
