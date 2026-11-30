CREATE TABLE hosts (
    name            TEXT PRIMARY KEY,
    zabbix_id       TEXT NOT NULL,
    reboot_required INTEGER,            -- NULL = unknown
    rejected_lines  INTEGER NOT NULL DEFAULT 0,
    updated_at      TEXT NOT NULL
) STRICT;

CREATE TABLE packages (
    host           TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    version        TEXT NOT NULL,
    arch           TEXT NOT NULL,
    source_name    TEXT NOT NULL,
    source_version TEXT NOT NULL
) STRICT;
CREATE INDEX packages_host ON packages(host);

CREATE TABLE upgradable (
    host         TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    current_ver  TEXT NOT NULL,
    candidate    TEXT NOT NULL,
    origin_suite TEXT NOT NULL
) STRICT;
CREATE INDEX upgradable_host ON upgradable(host);

CREATE TABLE containers (
    host            TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    image_ref       TEXT NOT NULL,
    image_digest    TEXT NOT NULL,
    compose_project TEXT NOT NULL,
    state           TEXT NOT NULL
) STRICT;
CREATE INDEX containers_host ON containers(host);

CREATE TABLE approvals (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    host         TEXT NOT NULL,
    template     TEXT NOT NULL,
    params       TEXT NOT NULL,          -- JSON object of extra vars
    requested_by TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    status       TEXT NOT NULL,          -- approved | started | refused | failed
    task_id      INTEGER NOT NULL DEFAULT 0,
    detail       TEXT NOT NULL DEFAULT ''
) STRICT;

-- Append-only, hash-chained audit log. Each row's hash covers the previous
-- hash and the canonical encoding of the row (see audit.go).
CREATE TABLE audit_log (
    id        INTEGER PRIMARY KEY,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT NOT NULL,
    params    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
) STRICT;

-- Defense in depth: the application never updates or deletes audit rows, and
-- the database refuses to. Verify() still detects tampering done by dropping
-- these triggers or editing the file offline.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
