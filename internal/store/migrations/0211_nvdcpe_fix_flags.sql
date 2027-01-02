-- Before 2027-01-01 the inferred-fix update (inferfix.go) did not filter by ecosystem: it could write the version that
-- apt offers into a vendor-repository finding (nvd-cpe) and set fix_inferred. The current code never touches these
-- rows, so such a flag stays. At start, ensureNVDCPEFixFlags clears them, rebuilds the derived counts of their hosts
-- and sets this row to ok.
INSERT OR REPLACE INTO summary_state(k, v) VALUES ('nvdcpe_fix_flags', 'stale');
