-- Package overview per tenant for /packages (docs/SCALE.md, section 33).
-- Like package_stats, but one set of rows per tenant. The key "" is the bucket of the hosts without a tenant.
-- A snapshot writes the rows of the tenants that have a changed host only.
CREATE TABLE package_scope_stats (
    scope    TEXT    NOT NULL,
    kind     TEXT    NOT NULL,
    name     TEXT    NOT NULL,
    srcs     TEXT    NOT NULL,   -- lowercase source package names (dpkg), comma separated; search only
    versions INTEGER NOT NULL,   -- distinct versions on the hosts of the tenant
    hosts    INTEGER NOT NULL,   -- distinct hosts of the tenant
    PRIMARY KEY (scope, kind, name)
) STRICT, WITHOUT ROWID;
CREATE INDEX package_scope_stats_name          ON package_scope_stats(scope, name, kind);
CREATE INDEX package_scope_stats_kn_desc       ON package_scope_stats(scope, kind DESC, name);
CREATE INDEX package_scope_stats_versions      ON package_scope_stats(scope, versions, name, kind);
CREATE INDEX package_scope_stats_versions_desc ON package_scope_stats(scope, versions DESC, name, kind);
CREATE INDEX package_scope_stats_hosts         ON package_scope_stats(scope, hosts, name, kind);
CREATE INDEX package_scope_stats_hosts_desc    ON package_scope_stats(scope, hosts DESC, name, kind);

-- The host lists one tenant was built from (JSON arrays of host names) and the kinds present. A request uses
-- the rows of a tenant only while its own host lists are the same.
CREATE TABLE package_scope_meta (
    scope      TEXT PRIMARY KEY,
    dpkg_hosts TEXT NOT NULL,
    lang_hosts TEXT NOT NULL,
    kinds      TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- The tenant and a digest of the package lists of each host at the last snapshot: a snapshot marks a tenant
-- when one of its hosts differs.
CREATE TABLE package_scope_host (
    host   TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    digest TEXT NOT NULL
) STRICT, WITHOUT ROWID;
