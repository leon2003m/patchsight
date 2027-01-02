-- The OS packages of every host were stored with the ecosystem (and history kind) "deb" and the package
-- kind "dpkg", also on rpm, apk and pacman hosts. They are stored as "os" now: the package format follows
-- from the OS of the host (hosts.os_id) and is not kept per row.

-- The partial index of the language findings of an image names the OS value: build it again for "os".
DROP INDEX image_findings_lang;

-- image_findings.ecosystem had the default 'deb' (0167). SQLite cannot change a default, so the column is
-- replaced. No index or trigger names it at this point.
ALTER TABLE image_findings RENAME COLUMN ecosystem TO ecosystem_0167;
ALTER TABLE image_findings ADD COLUMN ecosystem TEXT NOT NULL DEFAULT 'os';
-- An older version could store "os" as the ecosystem of a language result (the type of the Trivy result). Such a
-- row is not an OS package: it gets the marker "lang-os", which no row had before, so no key collides. The next
-- scan replaces it.
UPDATE image_findings SET ecosystem = CASE ecosystem_0167 WHEN 'os' THEN 'lang-os' ELSE ecosystem_0167 END WHERE ecosystem_0167 <> 'deb';
ALTER TABLE image_findings DROP COLUMN ecosystem_0167;
CREATE INDEX image_findings_lang ON image_findings(digest) WHERE ecosystem<>'os';

-- The update triggers of the grouped tables would count every rewritten row (measured: minutes on 1.35 million
-- findings): they are dropped for the rewrite, created again with the same definitions (a test compares them
-- with the definitions of the schema before this migration), and each rewritten host is counted once. The indexes stay: dropping and
-- building them again was slower.

-- Language rows stored as "os" (see image_findings above): before the triggers are dropped, so they are counted.
UPDATE findings SET ecosystem='lang-os' WHERE ecosystem='os';
UPDATE finding_groups SET ecosystem='lang-os' WHERE ecosystem='os';
UPDATE finding_group_counts SET ecosystem='lang-os' WHERE ecosystem='os';
UPDATE finding_group_status SET ecosystem='lang-os' WHERE ecosystem='os';
UPDATE funnel_units SET ecosystem='lang-os' WHERE ecosystem='os';
UPDATE finding_life SET ecosystem='lang-os' WHERE ecosystem='os';
-- Counts of such rows: derived from the findings, and "dpkg" is renamed to "os" below.
DELETE FROM package_vuln WHERE kind='os';
DROP TRIGGER rowcols_g_upd;
DROP TRIGGER mvh_finding_groups_upd;
DROP TRIGGER mvh_finding_group_counts_upd;
DROP TRIGGER mvh_funnel_units_upd;

UPDATE findings SET ecosystem='os' WHERE ecosystem='deb';
UPDATE finding_groups SET ecosystem='os' WHERE ecosystem='deb';
UPDATE finding_group_counts SET ecosystem='os' WHERE ecosystem='deb';
UPDATE finding_group_status SET ecosystem='os' WHERE ecosystem='deb';
UPDATE funnel_units SET ecosystem='os' WHERE ecosystem='deb';

-- Patch history.
UPDATE finding_life SET ecosystem='os' WHERE ecosystem='deb';
UPDATE pkg_changes SET kind='os' WHERE kind='deb';
UPDATE pkg_last_good SET kind='os' WHERE kind='deb';
UPDATE host_events SET a='os' WHERE a='deb' AND kind IN ('baseline','gap_inventory','churn_limit');

CREATE TRIGGER rowcols_g_upd AFTER UPDATE OF host,ecosystem,vuln_id,pkg,severity,fixed_version,first_seen,attack_vector,priv_required,impact,remote_unauth,title,source_name,binaries,sevrank,kev ON finding_groups BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_groups_upd AFTER UPDATE ON finding_groups BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_groups',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_groups',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_group_counts_upd AFTER UPDATE ON finding_group_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_group_counts',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_group_counts',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_funnel_units_upd AFTER UPDATE ON funnel_units BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('funnel_units',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'funnel_units',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

-- the write counters of the rewritten hosts (0120, 0142)
INSERT INTO rowcols_dirty(kind,key,ver) SELECT 'g',host,1 FROM (SELECT DISTINCT host FROM finding_group_counts WHERE ecosystem='os') WHERE true ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_groups',host,1 FROM (SELECT DISTINCT host FROM finding_group_counts WHERE ecosystem='os') WHERE true ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_group_counts',host,1 FROM (SELECT DISTINCT host FROM finding_group_counts WHERE ecosystem='os') WHERE true ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
INSERT INTO memo_ver(kind,key,ver) SELECT 'funnel_units',host,1 FROM (SELECT DISTINCT host FROM funnel_units WHERE ecosystem='os') WHERE true ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;

-- Stored package counts of the pages /packages.
UPDATE package_vuln SET kind='os' WHERE kind='dpkg';
UPDATE package_stats SET kind='os' WHERE kind='dpkg';
UPDATE package_scope_stats SET kind='os' WHERE kind='dpkg';
UPDATE package_stats_meta SET kinds=REPLACE(kinds,'"dpkg"','"os"');
UPDATE package_scope_meta SET kinds=REPLACE(kinds,'"dpkg"','"os"');

-- The stored page headers keep finding keys with the ecosystem. They are built again when read.
DELETE FROM header_store;

-- findings.ecosystem keeps DEFAULT 'deb' (0007): changing it would rebuild the whole table. A writer that
-- leaves the column out (or writes the old value) fails instead of making a row no rescan would replace.
CREATE TRIGGER findings_no_deb BEFORE INSERT ON findings WHEN NEW.ecosystem='deb' BEGIN
    SELECT RAISE(ABORT, 'findings.ecosystem must be set ("os" for OS packages)');
END;
