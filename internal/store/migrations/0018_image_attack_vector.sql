-- Same derived fields as findings (0017) for container image findings. Old rows
-- read 'unknown' until the image is scanned again.
ALTER TABLE image_findings ADD COLUMN attack_vector    TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE image_findings ADD COLUMN priv_required    TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE image_findings ADD COLUMN user_interaction TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE image_findings ADD COLUMN impact           TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE image_findings ADD COLUMN remote_unauth    INTEGER NOT NULL DEFAULT 0;
