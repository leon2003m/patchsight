-- The funnel on /vulns (level 1, package updates that fix act-now issues) reads the
-- finding groups that have a fix, from two sides: the Immediate tier and the CVEs on
-- KEV or with a high EPSS. Both indexes are partial (only groups with a fix), so
-- the query finds its rows with an index search and does not scan the table. They
-- hold the columns of the query, but SQLite still reads the table row of each
-- match, because tier_rank and hasfix are generated columns.
CREATE INDEX finding_groups_fix_tier ON finding_groups(tier_rank, host, vuln_id, ecosystem, gs, gv, pkg, installed, fixed_version, sevrank, hasfix) WHERE hasfix=1;
CREATE INDEX finding_groups_fix_vuln ON finding_groups(vuln_id, host, tier_rank, ecosystem, gs, gv, pkg, installed, fixed_version, sevrank, hasfix) WHERE hasfix=1;
