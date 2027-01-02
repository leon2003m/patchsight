-- Sets of tenants that a viewer of several tenants asked /packages for (docs/SCALE.md, section 37).
-- The rows of such a set are kept in package_scope_stats, package_scope_meta and package_vuln under the scope
-- key of the set (the tenant ids, sorted, joined with the character 0x1f). The distinct versions and CVEs of
-- several tenants are not the sum of the tenants, so a set has its own rows.
CREATE TABLE package_combo (
    key TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;
