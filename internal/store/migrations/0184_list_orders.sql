-- The order of the list of the open finding groups (the MCP tool list_vulns, docs/SCALE.md section 35): the
-- first page walks this index and stops after the page, so it reads no more rows than the page needs.
-- hasfix is the stored (fixed_version<>''), so ascending is "no fix first".
CREATE INDEX finding_groups_list ON finding_groups(sevrank, remote_unauth DESC, impact_rank, hasfix, host, pkg, vuln_id, installed, ecosystem);
