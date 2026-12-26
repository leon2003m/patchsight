-- Packages of known third-party repositories that are mapped to NVD products (internal/knownrepo, [[source.cpe]];
-- docs/THIRD-PARTY-MATCH.md). One row per host, package and version. upstream is '' when no upstream version could be
-- read from the package version: such a package is not covered. partial is not '' when the package holds more than the
-- products describe: not covered either. The rows of a host whose package origins are unknown stay. Written by
-- SaveThirdPartyMatches. No foreign key on hosts: every snapshot replaces the hosts rows.
CREATE TABLE third_party_matches (
    host           TEXT NOT NULL,
    name           TEXT NOT NULL,
    version        TEXT NOT NULL,
    source_name    TEXT NOT NULL,   -- source package of the deb package ('' = unknown)
    source_version TEXT NOT NULL,
    repo           TEXT NOT NULL,   -- name of the known source
    cpes           TEXT NOT NULL,   -- JSON list of CPE keys "a:vendor:product"
    upstream       TEXT NOT NULL,
    partial        TEXT NOT NULL,
    PRIMARY KEY (host, name, version)
) STRICT, WITHOUT ROWID;
