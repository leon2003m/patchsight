-- Why an inventory item of a host is "incomplete" (one row per item and reason): the Zabbix byte limit,
-- the agent cap, a damaged value, bad lines, unreadable paths. n is a count that belongs to the reason
-- (paths listed, lines rejected, ...), 0 when none. Rows stored before this table have no reason: the
-- host page then shows the old general text for that item.
CREATE TABLE item_cut_reasons (
    host TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    item TEXT NOT NULL,
    code TEXT NOT NULL,
    n    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, item, code)
) STRICT, WITHOUT ROWID;
