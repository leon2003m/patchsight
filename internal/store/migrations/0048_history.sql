-- Patch history (docs/HISTORY-DESIGN.md section 1). This migration creates the
-- tables and backfills the two dimension tables; the open lives are backfilled
-- later in resumable batches behind history_state marks.

-- Dimensions: compact integer keys for the multi-million-row history tables.
CREATE TABLE hist_hosts (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    zabbix_id     TEXT NOT NULL,
    tenant_id     TEXT NOT NULL DEFAULT '',   -- copy of hosts.tenant_id, same transaction; kept after the host is gone
    first_seen    INTEGER NOT NULL,
    gone_at       INTEGER,                    -- read-time end of every open life
    pkg_hash      TEXT NOT NULL DEFAULT '',
    lang_hash     TEXT NOT NULL DEFAULT '',
    ctr_hash      TEXT NOT NULL DEFAULT '',
    pkg_at        INTEGER NOT NULL DEFAULT 0, -- packages_at of the last good list (next window_from)
    pkg_gap_since INTEGER,                    -- package item truncated/missing/stale since
    scan_ok_at    INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX hist_hosts_zabbix ON hist_hosts(zabbix_id) WHERE zabbix_id<>'';

CREATE TABLE hist_digests (
    id            INTEGER PRIMARY KEY,
    digest        TEXT NOT NULL UNIQUE,
    repo          TEXT NOT NULL,
    first_seen    INTEGER NOT NULL,
    first_scan_at INTEGER,
    scan_ok_at    INTEGER,
    retired_at    INTEGER
) STRICT;

-- Package change log.
CREATE TABLE pkg_changes (
    id           INTEGER PRIMARY KEY,
    host_id      INTEGER NOT NULL,
    kind         TEXT NOT NULL,             -- deb | pypi | npm
    name         TEXT NOT NULL,
    arch         TEXT NOT NULL,
    source_name  TEXT NOT NULL,
    old_version  TEXT NOT NULL,             -- '' = installed
    new_version  TEXT NOT NULL,             -- '' = removed
    observed_at  INTEGER NOT NULL,          -- the refresh that saw it
    window_from  INTEGER NOT NULL,          -- Zabbix clock of the previous list
    window_to    INTEGER NOT NULL,          -- Zabbix clock of this list
    exact_at     INTEGER,                   -- NULL until a dpkg.log source exists
    approval_id  INTEGER NOT NULL DEFAULT 0,
    link         INTEGER NOT NULL DEFAULT 0, -- 0 outside PatchSight, 1 run overlaps window, 2 and package is a proposal target
    after_gap    INTEGER NOT NULL DEFAULT 0, -- window spans an inventory gap
    fixed_count  INTEGER NOT NULL DEFAULT 0  -- lives closed by this change
) STRICT;
CREATE INDEX pkg_changes_host ON pkg_changes(host_id, observed_at);
CREATE INDEX pkg_changes_name ON pkg_changes(name, observed_at, host_id);
CREATE INDEX pkg_changes_time ON pkg_changes(observed_at, name, host_id);

-- Only for hosts currently in a package gap; empty otherwise.
CREATE TABLE pkg_last_good (
    host_id     INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    name        TEXT NOT NULL,
    arch        TEXT NOT NULL,
    version     TEXT NOT NULL,
    source_name TEXT NOT NULL,
    PRIMARY KEY(host_id, kind, name, arch)
) STRICT, WITHOUT ROWID;

CREATE TABLE host_events (
    id          INTEGER PRIMARY KEY,
    host_id     INTEGER NOT NULL,
    at          INTEGER NOT NULL,
    until_at    INTEGER,
    kind        TEXT NOT NULL,  -- baseline | gap_inventory | gap_scan | gone | returned | renamed | tenant | reboot_on | reboot_off | os | rollout
    a           TEXT NOT NULL DEFAULT '',
    b           TEXT NOT NULL DEFAULT '',
    approval_id INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX host_events_host ON host_events(host_id, at);
CREATE INDEX host_events_open_gap ON host_events(kind, at) WHERE until_at IS NULL AND kind LIKE 'gap_%';

-- Finding lifecycle (hosts). Grain: (host, ecosystem, vuln_id, source package).
CREATE TABLE finding_life (
    id             INTEGER PRIMARY KEY,
    host_id        INTEGER NOT NULL,
    ecosystem      TEXT NOT NULL,
    vuln_id        TEXT NOT NULL,
    gs             TEXT NOT NULL,
    pkg            TEXT NOT NULL,           -- representative binary
    installed      TEXT NOT NULL,           -- last vulnerable version seen
    sevrank        INTEGER NOT NULL,
    tier_rank      INTEGER NOT NULL,
    tier_at        INTEGER NOT NULL,        -- when the current tier was entered
    fixed_version  TEXT NOT NULL,
    fix_at         INTEGER,                 -- NULL = no fix (never overdue)
    opened_at      INTEGER NOT NULL,        -- scan that first showed it
    opened_after   INTEGER NOT NULL,        -- previous good scan (0 = baseline)
    present_since  INTEGER NOT NULL,        -- vulnerable version installed since (0 = before recording began)
    closed_at      INTEGER,
    closed_after   INTEGER,
    reason         INTEGER,                 -- 1 fixed 2 removed 3 db_change 4 host_gone
    pkg_change_id  INTEGER,
    approval_id    INTEGER NOT NULL DEFAULT 0,
    fixed_to       INTEGER,                 -- end of exposure
    flags          INTEGER NOT NULL DEFAULT 0 -- 1 backfilled, 2 reopened, 4 fix_at approximate
) STRICT;
CREATE UNIQUE INDEX fl_open ON finding_life(host_id, ecosystem, vuln_id, gs) WHERE closed_at IS NULL;
CREATE INDEX fl_host_opened ON finding_life(host_id, opened_at);
CREATE INDEX fl_host_closed ON finding_life(host_id, closed_at) WHERE closed_at IS NOT NULL;
CREATE INDEX fl_vuln ON finding_life(vuln_id, opened_at, closed_at, host_id);
CREATE INDEX fl_change ON finding_life(pkg_change_id) WHERE pkg_change_id IS NOT NULL;

-- KEV is per CVE, not per life.
CREATE TABLE cve_flag_history (
    vuln_id TEXT NOT NULL,
    flag    TEXT NOT NULL,                  -- kev (later: epss_floor)
    from_at INTEGER NOT NULL,
    to_at   INTEGER,
    PRIMARY KEY(vuln_id, flag, from_at)
) STRICT, WITHOUT ROWID;

-- Images: facts per digest, deployments per container.
CREATE TABLE image_life (
    id            INTEGER PRIMARY KEY,
    digest_id     INTEGER NOT NULL,
    vuln_id       TEXT NOT NULL,
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    sevrank       INTEGER NOT NULL,
    tier_rank     INTEGER NOT NULL,
    tier_at       INTEGER NOT NULL,
    fixed_version TEXT NOT NULL,
    fix_at        INTEGER,
    opened_at     INTEGER NOT NULL,
    initial       INTEGER NOT NULL,         -- 1 = in the digest's first scan
    closed_at     INTEGER,
    reason        INTEGER                   -- only 3 db_change; retirement is hist_digests.retired_at
) STRICT;
CREATE UNIQUE INDEX il_open ON image_life(digest_id, vuln_id, pkg) WHERE closed_at IS NULL;
CREATE INDEX il_digest ON image_life(digest_id, vuln_id);
CREATE INDEX il_vuln ON image_life(vuln_id, digest_id, opened_at, closed_at);

CREATE TABLE container_deploy (
    id             INTEGER PRIMARY KEY,
    host_id        INTEGER NOT NULL,
    container      TEXT NOT NULL,
    digest_id      INTEGER NOT NULL,
    image_ref      TEXT NOT NULL,
    from_at        INTEGER NOT NULL,
    from_after     INTEGER NOT NULL,        -- previous good docker list (0 = baseline)
    to_at          INTEGER,
    to_after       INTEGER,
    prev_digest_id INTEGER                  -- the digest this container ran before (0 = new container)
) STRICT;
CREATE UNIQUE INDEX cd_open ON container_deploy(host_id, container) WHERE to_at IS NULL;
CREATE INDEX cd_host ON container_deploy(host_id, from_at);
CREATE INDEX cd_digest ON container_deploy(digest_id, from_at);

CREATE TABLE image_transitions (
    from_digest_id INTEGER NOT NULL,
    to_digest_id   INTEGER NOT NULL,
    fixed          INTEGER NOT NULL,
    introduced     INTEGER NOT NULL,
    computed_at    INTEGER NOT NULL,
    PRIMARY KEY(from_digest_id, to_digest_id)
) STRICT, WITHOUT ROWID;

-- Daily snapshots and activity.
CREATE TABLE daily_counts (
    day       INTEGER NOT NULL,
    sc        TEXT NOT NULL,                -- '*' or tenant
    loc       INTEGER NOT NULL,
    tier_rank INTEGER NOT NULL,
    sevrank   INTEGER NOT NULL,
    hasfix    INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY(sc, day, loc, tier_rank, sevrank, hasfix)
) STRICT, WITHOUT ROWID;

CREATE TABLE daily_host_counts (
    day       INTEGER NOT NULL,
    host_id   INTEGER NOT NULL,
    loc       INTEGER NOT NULL,
    tier_rank INTEGER NOT NULL,
    sevrank   INTEGER NOT NULL,
    hasfix    INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    PRIMARY KEY(day, host_id, loc, tier_rank, sevrank, hasfix)
) STRICT, WITHOUT ROWID;

CREATE TABLE daily_host_activity (
    day         INTEGER NOT NULL,
    host_id     INTEGER NOT NULL,
    pkg_changed INTEGER NOT NULL DEFAULT 0,
    opened      INTEGER NOT NULL DEFAULT 0,
    fixed       INTEGER NOT NULL DEFAULT 0,
    removed     INTEGER NOT NULL DEFAULT 0,
    db_closed   INTEGER NOT NULL DEFAULT 0,
    deploys     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(day, host_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE history_state (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;

-- Dimension backfill from the current state, so the upkeep starts from rows
-- equal to hosts and digests (digests: repo is filled by the upkeep when it
-- next sees the image reference).
INSERT INTO hist_hosts(name, zabbix_id, tenant_id, first_seen)
  SELECT name, zabbix_id, COALESCE(tenant_id,''), CAST(strftime('%s','now') AS INTEGER) FROM hosts;
INSERT INTO hist_digests(digest, repo, first_seen)
  SELECT digest, '', CAST(strftime('%s','now') AS INTEGER) FROM (
    SELECT digest FROM image_scans UNION SELECT image_digest FROM containers WHERE image_digest<>'');
