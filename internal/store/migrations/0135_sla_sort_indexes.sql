-- Sort order of the overdue list (internal/store/sla_list.go). A page sorted by CVE, package or fixed version
-- walks one of these indexes in order and stops after the page, instead of sorting every overdue finding.
-- The indexes hold only the open lives with a fix, like fl_sla and il_sla. They store no new data.
CREATE INDEX fl_k_cve   ON finding_life(vuln_id)       WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX fl_k_pkg   ON finding_life(pkg)           WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX fl_k_fixed ON finding_life(fixed_version) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX il_k_pkg   ON image_life(pkg)             WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX il_k_fixed ON image_life(fixed_version)   WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
