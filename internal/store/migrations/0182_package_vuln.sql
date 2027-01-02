-- Stored open-CVE counts per package (the /packages page, docs/SCALE.md section 31).
-- One row per scope (empty = every host, else one tenant id), kind and package name that has at
-- least one open CVE. A package without a row has none. The rows are kept in step with the findings by
-- the write transactions: only the names that changed are counted again (package_vuln_dirty).
CREATE TABLE package_vuln (
    scope TEXT NOT NULL,
    kind  TEXT NOT NULL,
    name  TEXT NOT NULL,
    n     INTEGER NOT NULL,   -- distinct open CVEs
    worst INTEGER NOT NULL,   -- 0 CRITICAL .. 4 UNKNOWN
    PRIMARY KEY (scope, kind, name)
) STRICT, WITHOUT ROWID;

-- package names whose count must be made again
CREATE TABLE package_vuln_dirty (
    pkg TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;

-- an assessment that is added, changed or removed changes the count of the packages of its findings
CREATE TRIGGER assessments_pv_ai AFTER INSERT ON assessments WHEN NEW.image='' BEGIN
    INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT pkg FROM findings WHERE host=NEW.host AND vuln_id=NEW.vuln_id;
END;
CREATE TRIGGER assessments_pv_au AFTER UPDATE ON assessments BEGIN
    INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT pkg FROM findings WHERE host=OLD.host AND vuln_id=OLD.vuln_id AND OLD.image='';
    INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT pkg FROM findings WHERE host=NEW.host AND vuln_id=NEW.vuln_id AND NEW.image='';
END;
CREATE TRIGGER assessments_pv_ad AFTER DELETE ON assessments WHEN OLD.image='' BEGIN
    INSERT OR IGNORE INTO package_vuln_dirty(pkg) SELECT pkg FROM findings WHERE host=OLD.host AND vuln_id=OLD.vuln_id;
END;
