-- Sandboxed software on the hosts: snaps, flatpak applications and AppImage files, from the Zabbix item
-- patchsight.sandboxed (read only with [sandboxed] enabled).
--   hosts.sandboxed_state  off     the feature is off (default; the host is judged without this source)
--                          unknown the feature is on, but the host has no current valid list: not covered, never clean
--                          ok      the host delivered a current list (sandboxed_apps holds it, an empty list = none found)
--   sandboxed_apps         one row per application. There is no product match: every row counts as not covered.
-- The rows of a host are replaced with every inventory refresh (like lang_packages).
ALTER TABLE hosts ADD COLUMN sandboxed_state TEXT NOT NULL DEFAULT 'off';

CREATE TABLE sandboxed_apps (
    host    TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    kind    TEXT NOT NULL,         -- snap | flatpak | appimage
    name    TEXT NOT NULL,         -- snap name, flatpak application ID, AppImage file name without suffix
    version TEXT NOT NULL,         -- '' = the host does not know it (AppImage)
    origin  TEXT NOT NULL,         -- snap channel, flatpak remote, '' for AppImage
    path    TEXT NOT NULL          -- '' = unknown
) STRICT;
CREATE INDEX sandboxed_apps_host ON sandboxed_apps(host);
