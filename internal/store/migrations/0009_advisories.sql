-- GitHub repository advisories for applications that Trivy cannot know
-- (docs/ZABBIX-KEYS.md: advisories). advisories holds the last successfully
-- fetched, non-withdrawn advisories per mapped repository; a failed fetch keeps
-- them. Matches against installed versions are stored as findings with the
-- ecosystem 'github-repo' (replaced only by the advisory matcher, never by a
-- Trivy scan) and as review rows for what could not be decided.
CREATE TABLE advisories (
    repo     TEXT NOT NULL,           -- owner/name
    ghsa     TEXT NOT NULL,
    cve      TEXT NOT NULL DEFAULT '',
    summary  TEXT NOT NULL,           -- untrusted text
    severity TEXT NOT NULL,           -- CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    url      TEXT NOT NULL,           -- only https://github.com/... or ''
    vulns    TEXT NOT NULL,           -- JSON: [{"range":"...","patched":"..."}]
    PRIMARY KEY (repo, ghsa)
) STRICT;

CREATE TABLE advisory_sources (
    repo     TEXT PRIMARY KEY,
    last_try TEXT NOT NULL,           -- last fetch attempt (RFC3339Nano)
    last_ok  TEXT NOT NULL DEFAULT '',-- last successful fetch, '' = never
    ok       INTEGER NOT NULL,        -- the last attempt succeeded
    error    TEXT NOT NULL DEFAULT ''
) STRICT;

-- Advisories of a mapped repository that could not be decided for an installed
-- application (range or version not comparable, no range). ghsa '' = the
-- installed version itself cannot be compared and the repository has no advisory.
CREATE TABLE advisory_review (
    host    TEXT NOT NULL,
    app     TEXT NOT NULL,
    version TEXT NOT NULL,
    ghsa    TEXT NOT NULL,
    reason  TEXT NOT NULL,
    title   TEXT NOT NULL,
    url     TEXT NOT NULL,
    PRIMARY KEY (host, app, version, ghsa)
) STRICT;
