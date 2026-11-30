-- Stored first seen of container findings (internal/store/container_seen.go).
--
-- The date of a container finding is derived from container_deploy and image_life
-- (combined_cont_seen.go). The "First seen" sort needs it for every container
-- finding, so the derived date is kept here, one row per dated container finding
-- (host, container name, CVE, package) that has a date; a finding that the history says
-- nothing about has no row.
-- seen is the text the page shows (RFC 3339, UTC), so that the order of the text is the
-- order of the page. The rows are written in the transactions that change the
-- containers, the image findings or the history, rebuilt after this migration
-- (summary_state is set stale), and checked by VerifyAggregates.
-- Parking does not read it: container findings are never parked.
CREATE TABLE container_seen (
    host        TEXT NOT NULL,
    cont        TEXT NOT NULL,
    vuln_id     TEXT NOT NULL,
    pkg         TEXT NOT NULL,
    seen        TEXT NOT NULL,
    since_start INTEGER NOT NULL,
    PRIMARY KEY (host, cont, vuln_id, pkg)
) WITHOUT ROWID, STRICT;
CREATE INDEX container_seen_seen ON container_seen(seen);

UPDATE summary_state SET v='stale' WHERE k='vulns';
