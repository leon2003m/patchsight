-- hist_open_cache: the "open CVEs on a day" list of the whole fleet (internal/store/hist_open_cache.go).
-- One row for each CVE that was open at the time end_key (the severity, the number of hosts, the
-- number of source packages and the earliest opened_at of its lives; the same numbers that
-- HistoryOpenCVEsOnDay computes from finding_life), for one scope (the whole fleet or the tenants of a user). end_key -1 is "the latest state": every end
-- at or after the store clock. The list used to be computed at read time from every life that
-- was open at that time (0.3 s at 600,000 lives, twice for each page). A row set is valid only
-- while its row in hist_open_meta exists. The triggers below delete the meta rows that a change
-- of finding_life or hist_hosts can make wrong: a change at time T makes every end_key >= T and
-- the latest state wrong, never an earlier day. The meta row is deleted, not the cached rows;
-- the next build of that end_key (EnsureHistOpen) replaces them, and the next build removes the
-- rows that have no meta row. The cache is built on demand and is only a copy:
-- Store.VerifyAggregates recomputes every valid entry from the lives.
CREATE TABLE hist_open_meta (
    scope    TEXT NOT NULL,   -- Scope.json: 'null' for the whole fleet, else the JSON array of tenant ids
    end_key  INTEGER NOT NULL,
    n        INTEGER NOT NULL,
    built_seq INTEGER NOT NULL, -- rises with every build: the oldest entries go first
    PRIMARY KEY (scope, end_key)
) WITHOUT ROWID, STRICT;

CREATE TABLE hist_open_cache (
    scope        TEXT NOT NULL,
    end_key      INTEGER NOT NULL,
    vuln_id      TEXT NOT NULL,
    sevrank      INTEGER NOT NULL,
    hosts        INTEGER NOT NULL,
    pkgs         INTEGER NOT NULL,
    first_opened INTEGER NOT NULL,
    PRIMARY KEY (scope, end_key, vuln_id)
) WITHOUT ROWID, STRICT;

-- a host that moves to another tenant changes the lists of the tenant scopes (and of no end only)
CREATE TRIGGER hist_open_host_tenant AFTER UPDATE OF tenant_id ON hist_hosts
WHEN OLD.tenant_id IS NOT NEW.tenant_id BEGIN
    DELETE FROM hist_open_meta;
END;

-- a life that appears or disappears counts from its opened_at on
CREATE TRIGGER hist_open_fl_ins AFTER INSERT ON finding_life BEGIN
    DELETE FROM hist_open_meta WHERE end_key = -1 OR end_key >= NEW.opened_at;
END;
CREATE TRIGGER hist_open_fl_del AFTER DELETE ON finding_life BEGIN
    DELETE FROM hist_open_meta WHERE end_key = -1 OR end_key >= OLD.opened_at;
END;
-- the grouping columns, the severity and the start of a life: all of its days change
CREATE TRIGGER hist_open_fl_upd AFTER UPDATE OF host_id, vuln_id, gs, sevrank, opened_at ON finding_life BEGIN
    DELETE FROM hist_open_meta WHERE end_key = -1 OR end_key >= MIN(OLD.opened_at, NEW.opened_at);
END;
-- the end of a life: the days from the earlier of the old and the new end on change
CREATE TRIGGER hist_open_fl_closed AFTER UPDATE OF closed_at ON finding_life
WHEN OLD.closed_at IS NOT NEW.closed_at BEGIN
    DELETE FROM hist_open_meta WHERE end_key = -1 OR end_key >= MIN(COALESCE(OLD.closed_at, 9223372036854775807), COALESCE(NEW.closed_at, 9223372036854775807));
END;
-- a host that leaves the inventory (or comes back) hides (or shows) its open lives from gone_at on
CREATE TRIGGER hist_open_host_gone AFTER UPDATE OF gone_at ON hist_hosts
WHEN OLD.gone_at IS NOT NEW.gone_at BEGIN
    DELETE FROM hist_open_meta WHERE end_key = -1 OR end_key >= MIN(COALESCE(OLD.gone_at, 9223372036854775807), COALESCE(NEW.gone_at, 9223372036854775807));
END;
CREATE TRIGGER hist_open_host_del AFTER DELETE ON hist_hosts BEGIN
    DELETE FROM hist_open_meta;
END;
