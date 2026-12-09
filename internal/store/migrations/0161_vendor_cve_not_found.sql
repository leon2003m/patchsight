-- Per-CVE vendor sources: was the last answer a real HTTP 404? NULL = not known (rows from before this
-- column), 0 = an answer, 1 = HTTP 404. The doctor counts only 1 to find a wrong base URL.
ALTER TABLE vendor_cve_cache ADD COLUMN not_found INTEGER;
