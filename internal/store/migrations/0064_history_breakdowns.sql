-- Breakdown pages of the patch history: the lives of one package (by source package
-- or by binary package name) and the daily severity counts of one host. Without these
-- the two reads would scan every finding life, or every daily host count.
CREATE INDEX fl_gs ON finding_life(gs, vuln_id);
CREATE INDEX fl_pkg ON finding_life(pkg, vuln_id);
CREATE INDEX dhc_host ON daily_host_counts(host_id, day);
-- The open lives of the fleet by CVE, for the "open on a day" list. The read scans this index (every open life).
CREATE INDEX fl_open_cover ON finding_life(vuln_id, host_id, gs, sevrank, opened_at) WHERE closed_at IS NULL;
