-- Migration 0189: lists that sort and page in SQL (docs/SCALE.md, section 40). Four parts: hist_open_cache repair per CVE,
-- containers.image_repo, image_findings_lang and the sort numbers of host_rollup.
-- hist_open_cache is kept per CVE (internal/store/hist_open_cache.go). Before this migration any change of a
-- life deleted the meta row of every entry that the change could touch, and the next read built the whole entry
-- again (0.3 to 0.7 s at 1.2M lives). Now a change of a life only marks its CVE in hist_open_dirty, and an entry
-- is repaired for the marked CVEs alone.
--
-- hist_open_state.seq rises with every mark. hist_open_dirty has one row for each CVE that changed: the seq of its
-- last change and the earliest time t of the changes since the row was made. An entry (scope, end_key) built or
-- repaired at hist_open_meta.applied_seq is wrong for a CVE when the row of the CVE has a higher seq and
-- (end_key = -1 or t <= end_key); the same rule as the old triggers had for the whole entry.
--
-- The triggers write nothing while no entry exists (a build starts from the lives and needs no marks).
-- A host that moves, leaves or comes back still deletes the entries: it changes every CVE of the host.
-- Store.VerifyAggregates recomputes every valid entry from the lives.
ALTER TABLE hist_open_meta ADD COLUMN applied_seq INTEGER NOT NULL DEFAULT 0;

CREATE TABLE hist_open_state (
    id  INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL
) STRICT;
INSERT INTO hist_open_state(id, seq) VALUES (1, 0);

CREATE TABLE hist_open_dirty (
    vuln_id TEXT NOT NULL PRIMARY KEY,
    seq     INTEGER NOT NULL,
    t       INTEGER NOT NULL
) WITHOUT ROWID, STRICT;
CREATE INDEX hist_open_dirty_seq ON hist_open_dirty(seq);

DROP TRIGGER hist_open_fl_ins;
DROP TRIGGER hist_open_fl_del;
DROP TRIGGER hist_open_fl_upd;
DROP TRIGGER hist_open_fl_closed;

-- a life that appears or disappears counts from its opened_at on
CREATE TRIGGER hist_open_fl_ins AFTER INSERT ON finding_life WHEN EXISTS (SELECT 1 FROM hist_open_meta) BEGIN
    UPDATE hist_open_state SET seq = seq + 1;
    INSERT INTO hist_open_dirty(vuln_id, seq, t) VALUES (NEW.vuln_id, (SELECT seq FROM hist_open_state), NEW.opened_at)
    ON CONFLICT(vuln_id) DO UPDATE SET seq = excluded.seq, t = MIN(t, excluded.t);
END;
CREATE TRIGGER hist_open_fl_del AFTER DELETE ON finding_life WHEN EXISTS (SELECT 1 FROM hist_open_meta) BEGIN
    UPDATE hist_open_state SET seq = seq + 1;
    INSERT INTO hist_open_dirty(vuln_id, seq, t) VALUES (OLD.vuln_id, (SELECT seq FROM hist_open_state), OLD.opened_at)
    ON CONFLICT(vuln_id) DO UPDATE SET seq = excluded.seq, t = MIN(t, excluded.t);
END;
-- the grouping columns, the severity and the start of a life: all of its days change; a moved CVE marks both ids
CREATE TRIGGER hist_open_fl_upd AFTER UPDATE OF host_id, vuln_id, gs, sevrank, opened_at ON finding_life WHEN EXISTS (SELECT 1 FROM hist_open_meta) BEGIN
    UPDATE hist_open_state SET seq = seq + 1;
    INSERT INTO hist_open_dirty(vuln_id, seq, t) VALUES (OLD.vuln_id, (SELECT seq FROM hist_open_state), MIN(OLD.opened_at, NEW.opened_at))
    ON CONFLICT(vuln_id) DO UPDATE SET seq = excluded.seq, t = MIN(t, excluded.t);
    INSERT INTO hist_open_dirty(vuln_id, seq, t) VALUES (NEW.vuln_id, (SELECT seq FROM hist_open_state), MIN(OLD.opened_at, NEW.opened_at))
    ON CONFLICT(vuln_id) DO UPDATE SET seq = excluded.seq, t = MIN(t, excluded.t);
END;
-- the end of a life: the days from the earlier of the old and the new end on change
CREATE TRIGGER hist_open_fl_closed AFTER UPDATE OF closed_at ON finding_life
WHEN OLD.closed_at IS NOT NEW.closed_at AND EXISTS (SELECT 1 FROM hist_open_meta) BEGIN
    UPDATE hist_open_state SET seq = seq + 1;
    INSERT INTO hist_open_dirty(vuln_id, seq, t) VALUES (NEW.vuln_id, (SELECT seq FROM hist_open_state), MIN(COALESCE(OLD.closed_at, 9223372036854775807), COALESCE(NEW.closed_at, 9223372036854775807)))
    ON CONFLICT(vuln_id) DO UPDATE SET seq = excluded.seq, t = MIN(t, excluded.t);
END;

-- containers.image_repo is ImageRepo(image_ref) (Go, containers_inv.go), written with every container row, so that
-- the image view of /containers can group, sort and page in SQL. A reference without '@' digest and ':' tag after
-- the last '/' is its own repository; an empty one is '(unknown image)'. The UPDATE writes it for the rows that
-- exist (the same rule as the Go function; TestImageRepoColumnEqualsImageRepo compares the two).
ALTER TABLE containers ADD COLUMN image_repo TEXT NOT NULL DEFAULT '';
UPDATE containers SET image_repo = (CASE WHEN (CASE WHEN instr(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':')>0 THEN rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/',''))||substr(rtrim(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),replace(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':','')),1,length(rtrim(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),replace(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':','')))-1) ELSE (CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END) END)='' THEN '(unknown image)' ELSE (CASE WHEN instr(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':')>0 THEN rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/',''))||substr(rtrim(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),replace(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':','')),1,length(rtrim(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),replace(substr((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),length(rtrim((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),replace((CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END),'/','')))+1),':','')))-1) ELSE (CASE WHEN instr(image_ref,'@')>0 THEN substr(image_ref,1,instr(image_ref,'@')-1) ELSE image_ref END) END) END);
CREATE INDEX containers_repo ON containers(image_repo, host);

-- The image rows of /containers count the language findings of a digest. A partial index holds only those rows
-- (few), so the count does not read the findings of the image.
CREATE INDEX image_findings_lang ON image_findings(digest) WHERE ecosystem<>'deb';

-- The host list (/hosts) orders and pages the host names in SQL. The sort numbers of a host are generated columns
-- of its stored rollup (host_rollup.body is the JSON of hostRollup): open critical and open high groups (the group
-- counts without the parked ones), upgradable packages, packages and containers. They are computed from the JSON
-- when the rollup is written; no Go code writes them.
ALTER TABLE host_rollup ADD COLUMN k_crit INTEGER GENERATED ALWAYS AS (COALESCE(json_extract(body,'$.GC[0][0]'),0)-COALESCE(json_extract(body,'$.GC[0][2]'),0)) VIRTUAL;
ALTER TABLE host_rollup ADD COLUMN k_high INTEGER GENERATED ALWAYS AS (COALESCE(json_extract(body,'$.GC[1][0]'),0)-COALESCE(json_extract(body,'$.GC[1][2]'),0)) VIRTUAL;
ALTER TABLE host_rollup ADD COLUMN k_upg  INTEGER GENERATED ALWAYS AS (COALESCE(json_extract(body,'$.Upgradable'),0)) VIRTUAL;
ALTER TABLE host_rollup ADD COLUMN k_pkgs INTEGER GENERATED ALWAYS AS (COALESCE(json_extract(body,'$.Packages'),0)) VIRTUAL;
ALTER TABLE host_rollup ADD COLUMN k_ctrs INTEGER GENERATED ALWAYS AS (COALESCE(json_extract(body,'$.Containers'),0)) VIRTUAL;
