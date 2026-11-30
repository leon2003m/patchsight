-- Vendor verdicts: what a distribution says about a CVE in a package of one
-- release (will not fix, fix deferred, minor, ...), with its short note and the
-- link to the vendor's page. Public vendor data keyed by (source, release,
-- package, CVE), never by host: the host's OS decides which rows apply. A
-- verdict is shown next to a finding and never hides or re-counts it.
CREATE TABLE vendor_verdicts (
    source    TEXT NOT NULL,   -- debian | redhat | ubuntu
    release   TEXT NOT NULL,   -- debian codename, or the RHEL major version
    pkg       TEXT NOT NULL,
    cve       TEXT NOT NULL,
    verdict   TEXT NOT NULL,   -- will_not_fix | deferred | minor | affected | not_affected
    raw_state TEXT NOT NULL,   -- the vendor's own state text, cleaned
    note      TEXT NOT NULL,   -- cleaned, at most 300 characters
    url       TEXT NOT NULL,   -- the vendor tracker page, built from the validated CVE id
    PRIMARY KEY (source, release, cve, pkg)
) WITHOUT ROWID, STRICT;

-- State of each source (like exploit_feeds, kept apart so the exploit feed
-- state and the status output stay as they are).
CREATE TABLE vendor_feeds (
    source    TEXT PRIMARY KEY,
    last_try  TEXT NOT NULL DEFAULT '',
    last_ok   TEXT NOT NULL DEFAULT '',
    rows      INTEGER NOT NULL DEFAULT 0,
    data_date TEXT NOT NULL DEFAULT '',
    error     TEXT NOT NULL DEFAULT ''
) STRICT;

-- Red Hat and Ubuntu are queried per CVE (only CVEs with findings on hosts of
-- that family): when each one was last asked, so the refresh interval and the
-- rate limit hold.
CREATE TABLE vendor_cve_cache (
    source   TEXT NOT NULL,
    cve      TEXT NOT NULL,
    last_try TEXT NOT NULL,
    last_ok  TEXT NOT NULL DEFAULT '',
    error    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, cve)
) WITHOUT ROWID, STRICT;
