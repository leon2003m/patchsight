-- Plugins, themes and modules of web applications (WordPress, Drupal, Nextcloud, ...), read from
-- their metadata files by the lang scanner (docs/ZABBIX-KEYS.md: lang, row type "plugin").
-- No advisory source exists for them yet, so every row counts as not covered. Replaced with the
-- host snapshot like lang_packages.
CREATE TABLE app_plugins (
    host    TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    app     TEXT NOT NULL,           -- wordpress | drupal | nextcloud | joomla | glpi | moodle
    kind    TEXT NOT NULL,           -- plugin | theme | module | app | component | template
    slug    TEXT NOT NULL,
    version TEXT NOT NULL,           -- "unknown" when the metadata has no usable version
    path    TEXT NOT NULL,           -- one example location
    count   INTEGER NOT NULL         -- number of locations
) STRICT;
CREATE INDEX app_plugins_host ON app_plugins(host);
