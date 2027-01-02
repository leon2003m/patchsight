-- A finding without a fixed version from the scanner can get an inferred fix:
-- the version that apt offers for the package (see inferfix.go).
--   0 = fixed_version is the scanner's own data (or empty)
--   1 = inferred from an apt candidate of a security source
--   2 = inferred from an apt candidate whose source is not known to be a security source
ALTER TABLE findings ADD COLUMN fix_inferred INTEGER NOT NULL DEFAULT 0;
CREATE INDEX findings_fix_inferred ON findings(host) WHERE fix_inferred > 0;
