-- Waiting for upstream (internal/store/upstream_wait.go): a container finding that has a fixed package version,
-- while every container of the image already runs the newest upstream release. The operator has no step, so
-- fixed_version is '' for that time (no fix list, no SLA clock) and waiting_fix keeps the fixed version.
-- upstream_wait holds the digests in this state: a scan of one of them applies the state to its findings.
ALTER TABLE image_findings ADD COLUMN waiting_fix TEXT NOT NULL DEFAULT '';
CREATE TABLE upstream_wait (
    digest  TEXT NOT NULL PRIMARY KEY,
    release TEXT NOT NULL -- the upstream release the containers run
) STRICT, WITHOUT ROWID;
