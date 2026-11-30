-- Python and npm packages (docs/ZABBIX-KEYS.md: lang). lang_state is
-- "unknown" until a fresh, valid item arrived (missing / unsupported /
-- rejected / too old), so that unknown is never mistaken for "no packages".
ALTER TABLE hosts ADD COLUMN lang_state     TEXT    NOT NULL DEFAULT 'unknown';  -- unknown | ok
ALTER TABLE hosts ADD COLUMN lang_at        TEXT    NOT NULL DEFAULT '';         -- when the host generated the list (RFC3339)
ALTER TABLE hosts ADD COLUMN lang_truncated INTEGER NOT NULL DEFAULT 0;

CREATE TABLE lang_packages (
    host      TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,         -- pypi | npm
    name      TEXT NOT NULL,
    version   TEXT NOT NULL,
    path      TEXT NOT NULL,         -- one example location
    count     INTEGER NOT NULL       -- number of locations
) STRICT;
CREATE INDEX lang_packages_host ON lang_packages(host);

-- Findings carry the ecosystem (deb | pypi | npm) and, for language packages,
-- an example path. The ecosystem is part of the key: a pypi and an npm package
-- may share a name. Only deb findings may become apt fix proposals.
CREATE TABLE findings_new (
    host          TEXT NOT NULL,
    ecosystem     TEXT NOT NULL DEFAULT 'deb',
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    path          TEXT NOT NULL DEFAULT '',
    vuln_id       TEXT NOT NULL,
    severity      TEXT NOT NULL,
    fixed_version TEXT NOT NULL,
    status        TEXT NOT NULL,
    title         TEXT NOT NULL,
    url           TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    PRIMARY KEY (host, ecosystem, vuln_id, pkg, installed)
) STRICT;
INSERT INTO findings_new(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
  SELECT host,'deb',pkg,installed,'',vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen FROM findings;
DROP TABLE findings;
ALTER TABLE findings_new RENAME TO findings;
CREATE INDEX findings_severity ON findings(severity);
