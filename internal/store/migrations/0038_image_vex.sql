-- Maintainer VEX (docs/MAINTAINER-VEX.md): what the maintainer of an image says
-- about a finding in a VEX document that Trivy applied (VEX attestation in the
-- registry or a VEX repository). Stored with the image finding, so it follows the
-- digest. Empty vex_status = no statement. The text is cleaned and capped before it
-- is stored. Whether a statement lowers the finding is decided when it is read
-- (not_affected / fixed only, never with KEV, high EPSS or a human assessment).
ALTER TABLE image_findings ADD COLUMN vex_status    TEXT NOT NULL DEFAULT '';  -- not_affected | fixed | affected | under_investigation
ALTER TABLE image_findings ADD COLUMN vex_statement TEXT NOT NULL DEFAULT '';
ALTER TABLE image_findings ADD COLUMN vex_source    TEXT NOT NULL DEFAULT '';
ALTER TABLE image_findings ADD COLUMN vex_url       TEXT NOT NULL DEFAULT '';
