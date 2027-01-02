-- Stored proposal ranking: the sort keys and the list display of every open
-- proposal are computed outside the request (internal/proprank.Ensure) and kept
-- here, so /proposals pages with SQL (ORDER BY + LIMIT) and decodes only the
-- listed rows. A rank row is absent = dirty: the triggers below drop it whenever
-- the targets or the state of its proposal change, and Ensure refills it.

-- proposal_list is a slim, trigger-maintained copy of the proposals row without
-- the targets JSON (up to hundreds of KB). SQLite keeps the columns that come
-- after a big value in its overflow pages, so a query that sorts or filters
-- proposals by created_at, updated_at, ... would read every targets blob. The
-- list and the ranking read this table instead. Scope is checked on its host.
CREATE TABLE proposal_list (
    id               INTEGER PRIMARY KEY,
    host             TEXT NOT NULL,
    template         TEXT NOT NULL,
    state            TEXT NOT NULL,
    target_hash      TEXT NOT NULL,
    approval_id      INTEGER NOT NULL,
    task_finished_at TEXT NOT NULL,
    reason           TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    target_count     INTEGER NOT NULL,   -- number of targets
    -- bumped on every change of targets or state: a rank computed from an
    -- older revision is never stored
    rank_rev         INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX proposal_list_state ON proposal_list(state);
CREATE INDEX proposal_list_host ON proposal_list(host);

INSERT INTO proposal_list(id,host,template,state,target_hash,approval_id,task_finished_at,reason,created_at,updated_at,target_count)
    SELECT id,host,template,state,target_hash,approval_id,task_finished_at,reason,created_at,updated_at,json_array_length(targets) FROM proposals;

CREATE TABLE proposal_rank (
    proposal_id   INTEGER PRIMARY KEY REFERENCES proposals(id) ON DELETE CASCADE,
    -- the ordering keys (see internal/proprank): smaller bucket/tier/exposure/
    -- disruption first, bigger of everything else first
    bucket        INTEGER NOT NULL,
    kev           INTEGER NOT NULL,
    kev_targets   INTEGER NOT NULL,
    tier_rank     INTEGER NOT NULL,
    exposure      INTEGER NOT NULL,
    tier_targets  INTEGER NOT NULL,
    remote_unauth INTEGER NOT NULL,
    epss          INTEGER NOT NULL,
    sev           INTEGER NOT NULL,
    fix_clear     INTEGER NOT NULL,
    disruption    INTEGER NOT NULL,
    cve_count     INTEGER NOT NULL,
    keys_json     TEXT NOT NULL,   -- proprank.Keys for the "why this rank" text
    fix           TEXT NOT NULL,   -- one-line fix summary of the list
    tier          TEXT NOT NULL    -- worst tier shown in the list
) STRICT;

-- One row: the fingerprint of the ranking inputs the stored ranks were computed
-- from (feeds, exposure file, snapshot), see proprank.Ensure.
CREATE TABLE proposal_rank_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    fp          TEXT NOT NULL DEFAULT '',
    ranked_at   TEXT NOT NULL DEFAULT '',
    epoch       INTEGER NOT NULL DEFAULT 0,  -- bumped when a refresh changed apt/container data
    snapshot_fp TEXT NOT NULL DEFAULT ''
) STRICT;
INSERT INTO proposal_rank_state(id) VALUES (1);

CREATE TRIGGER proposals_list_ins AFTER INSERT ON proposals BEGIN
    INSERT INTO proposal_list(id,host,template,state,target_hash,approval_id,task_finished_at,reason,created_at,updated_at,target_count)
    VALUES (NEW.id,NEW.host,NEW.template,NEW.state,NEW.target_hash,NEW.approval_id,NEW.task_finished_at,NEW.reason,NEW.created_at,NEW.updated_at,json_array_length(NEW.targets));
END;
-- any update refreshes the copy (cheap: no targets involved)
CREATE TRIGGER proposals_list_upd AFTER UPDATE ON proposals BEGIN
    UPDATE proposal_list SET host=NEW.host, template=NEW.template, state=NEW.state, target_hash=NEW.target_hash, approval_id=NEW.approval_id,
        task_finished_at=NEW.task_finished_at, reason=NEW.reason, created_at=NEW.created_at, updated_at=NEW.updated_at WHERE id=NEW.id;
END;
-- the targets or the state changed: the stored rank is stale
CREATE TRIGGER proposals_rank_upd AFTER UPDATE OF targets, state ON proposals BEGIN
    DELETE FROM proposal_rank WHERE proposal_id = NEW.id;
    UPDATE proposal_list SET rank_rev = rank_rev + 1, target_count = json_array_length(NEW.targets) WHERE id = NEW.id;
END;
CREATE TRIGGER proposals_list_del AFTER DELETE ON proposals BEGIN
    DELETE FROM proposal_list WHERE id = OLD.id;
END;
