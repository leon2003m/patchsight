-- Fleet-wide package overview for /packages: one row per (kind, name) with the
-- distinct version and host counts, maintained by refreshPackageStats (called at
-- the end of ReplaceSnapshot, the only writer of packages and lang_packages) and
-- rebuilt once at Open when package_stats_meta is missing. One index per sort
-- key and direction, so every page is an index-ordered LIMIT/OFFSET.
CREATE TABLE package_stats (
    id       INTEGER PRIMARY KEY,
    kind     TEXT    NOT NULL,
    name     TEXT    NOT NULL,
    srcs     TEXT    NOT NULL,   -- lowercase source package names (dpkg), space separated; search only
    versions INTEGER NOT NULL,
    hosts    INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX package_stats_kn        ON package_stats(kind, name);
CREATE INDEX package_stats_kn_desc          ON package_stats(kind DESC, name);
CREATE INDEX package_stats_name             ON package_stats(name, kind);
CREATE INDEX package_stats_versions         ON package_stats(versions, name, kind);
CREATE INDEX package_stats_versions_desc    ON package_stats(versions DESC, name, kind);
CREATE INDEX package_stats_hosts            ON package_stats(hosts, name, kind);
CREATE INDEX package_stats_hosts_desc       ON package_stats(hosts DESC, name, kind);

-- Substring search (>= 3 characters) over name and source names.
CREATE VIRTUAL TABLE package_search USING fts5(name, srcs, tokenize='trigram');

-- The host sets package_stats was built from (JSON arrays of host names, the same
-- "usable list" rule the request applies) and the kinds present. The fast path
-- is only used while the request's sets are identical.
CREATE TABLE package_stats_meta (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    dpkg_hosts TEXT NOT NULL,
    lang_hosts TEXT NOT NULL,
    kinds      TEXT NOT NULL
) STRICT;

-- Detail lookups by name (version breakdown of the listed packages).
CREATE INDEX packages_by_name      ON packages(name, version, host);
CREATE INDEX lang_packages_by_name ON lang_packages(name, ecosystem, version, host);
