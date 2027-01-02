-- What a scan could not judge although it succeeded. Fixed machine-readable
-- reasons only (comma separated, empty = none), never text from Trivy.
-- scan_state.limits: host scan limits, e.g. os-eol, os-unknown, findings-rejected.
-- image_scans.limits: reasons (os-eol, os-unknown, no-os-no-packages,
-- findings-rejected); the findings are stored and shown, but the image does
-- not count as covered.
ALTER TABLE scan_state ADD COLUMN limits TEXT NOT NULL DEFAULT '';
ALTER TABLE image_scans ADD COLUMN limits TEXT NOT NULL DEFAULT '';
