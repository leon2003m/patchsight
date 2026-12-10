-- Paths a host helper could not read (no permission for the unprivileged zabbix user).
-- The agent scripts list them as "@unreadable <path>" lines (unmanaged-files and lang items).
-- They are not scanned: they never count as clean. source is the Zabbix item key.
CREATE TABLE unreadable_paths (
    host   TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    source TEXT NOT NULL,
    path   TEXT NOT NULL,
    PRIMARY KEY (host, source, path)
) STRICT, WITHOUT ROWID;
