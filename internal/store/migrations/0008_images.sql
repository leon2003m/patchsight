-- Container image scanning (visibility only). The containers table is rewritten
-- with every inventory refresh, so scan results live in their own tables, keyed
-- by image digest (same digest = same content, scanned once per Trivy DB version).
ALTER TABLE hosts ADD COLUMN docker_state TEXT NOT NULL DEFAULT 'unknown';   -- unknown | ok
-- scan_ref: registry/repo@sha256:hex built by patchsight from an allowlisted
-- registry, '' if the container cannot be scanned; skip_reason says why.
ALTER TABLE containers ADD COLUMN scan_ref    TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN skip_reason TEXT NOT NULL DEFAULT '';

CREATE TABLE image_scans (
    digest     TEXT PRIMARY KEY,
    ref        TEXT NOT NULL,          -- what was handed to trivy
    db_version TEXT NOT NULL,          -- Trivy DB UpdatedAt of the last successful scan
    scanned_at TEXT NOT NULL,          -- last attempt
    ok         INTEGER NOT NULL,       -- 1 = findings are those of db_version
    error      TEXT NOT NULL DEFAULT '',
    rejected   INTEGER NOT NULL DEFAULT 0   -- report entries dropped by validation
) STRICT;

CREATE TABLE image_findings (
    digest        TEXT NOT NULL REFERENCES image_scans(digest) ON DELETE CASCADE,
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    vuln_id       TEXT NOT NULL,
    severity      TEXT NOT NULL,       -- CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    fixed_version TEXT NOT NULL,       -- '' = no fix available
    status        TEXT NOT NULL,
    title         TEXT NOT NULL,
    url           TEXT NOT NULL,
    PRIMARY KEY (digest, vuln_id, pkg, installed)
) STRICT;
