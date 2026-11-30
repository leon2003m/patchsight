-- OS of each host (from system.sw.os.get) and CVE findings from Trivy.
ALTER TABLE hosts ADD COLUMN os_id      TEXT NOT NULL DEFAULT '';  -- debian | ubuntu | '' (unknown/unsupported)
ALTER TABLE hosts ADD COLUMN os_version TEXT NOT NULL DEFAULT '';  -- debian major or ubuntu YY.MM
ALTER TABLE hosts ADD COLUMN os_pretty  TEXT NOT NULL DEFAULT '';

-- No foreign key to hosts: ReplaceSnapshot rewrites the hosts table on every
-- inventory refresh and must not wipe findings. Orphans are pruned by the scanner.
CREATE TABLE findings (
    host          TEXT NOT NULL,
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    vuln_id       TEXT NOT NULL,
    severity      TEXT NOT NULL,       -- CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    fixed_version TEXT NOT NULL,       -- '' = no fix available
    status        TEXT NOT NULL,       -- Trivy status: fixed, affected, will_not_fix, ...
    title         TEXT NOT NULL,
    url           TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    PRIMARY KEY (host, vuln_id, pkg, installed)
) STRICT;
CREATE INDEX findings_severity ON findings(severity);

CREATE TABLE scan_state (
    host       TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,          -- hash of OS + package set that was scanned
    db_version TEXT NOT NULL,          -- Trivy DB UpdatedAt at scan time
    scanned_at TEXT NOT NULL,          -- last attempt
    ok         INTEGER NOT NULL,       -- 1 = findings are current as of scanned_at
    error      TEXT NOT NULL DEFAULT ''
) STRICT;
