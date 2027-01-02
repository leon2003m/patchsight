-- Software the CVE scan does not cover (docs/ZABBIX-KEYS.md: dpkg-origin,
-- unmanaged-files, unmanaged-procs). Each source has a state per host so that
-- "item missing / unsupported / rejected" (unknown) is never mistaken for
-- "nothing found" (ok, empty).
ALTER TABLE hosts ADD COLUMN origin_state TEXT NOT NULL DEFAULT 'unknown';  -- unknown | ok | no-distro
ALTER TABLE hosts ADD COLUMN files_state  TEXT NOT NULL DEFAULT 'unknown';  -- unknown | ok
ALTER TABLE hosts ADD COLUMN procs_state  TEXT NOT NULL DEFAULT 'unknown';  -- unknown | ok

CREATE TABLE out_of_distro (
    host    TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    version TEXT NOT NULL,
    origin  TEXT NOT NULL            -- apt Release "o=" value, or dpkg-status
) STRICT;
CREATE INDEX out_of_distro_host ON out_of_distro(host);

CREATE TABLE unmanaged (
    host TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    kind TEXT NOT NULL,              -- file | process
    path TEXT NOT NULL
) STRICT;
CREATE INDEX unmanaged_host ON unmanaged(host);
