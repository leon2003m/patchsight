-- rowcols_dirty: which hosts and image digests had their finding rows written (internal/store/rowcols.go).
-- The in-memory copy of the findings keeps, for each host (kind 'g') and each digest (kind 'i'), the number
-- it saw. When the number of a key is different, the copy reads the rows of that key again and keeps the
-- rest. Triggers on finding_groups and image_findings count every insert, delete and update of the columns
-- the copy is made of (not vrank, last_seen or other columns it does not read), so no writer can forget it.
-- Store.VerifyAggregates compares the copy with the tables.
-- The kinds 'k' (table kev) and 'e' (table epss) have one key, the empty text, and count every write of the
-- feed tables: the reads of the exploit feeds are kept in memory until the number changes (feedmemo.go).
CREATE TABLE rowcols_dirty (
    kind TEXT NOT NULL,
    key  TEXT NOT NULL,
    ver  INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID, STRICT;

CREATE TRIGGER rowcols_g_ins AFTER INSERT ON finding_groups BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_g_del AFTER DELETE ON finding_groups BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_g_upd AFTER UPDATE OF host,ecosystem,vuln_id,pkg,severity,fixed_version,first_seen,attack_vector,priv_required,impact,remote_unauth,title,source_name,binaries,sevrank,kev ON finding_groups BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('g',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER rowcols_i_ins AFTER INSERT ON image_findings BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('i',NEW.digest,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_i_del AFTER DELETE ON image_findings BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('i',OLD.digest,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_i_upd AFTER UPDATE OF digest,vuln_id,severity,fixed_version,attack_vector,priv_required,impact,remote_unauth,title,pkg,status,vex_status,installed,kev ON image_findings BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('i',OLD.digest,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('i',NEW.digest,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER rowcols_kev_ins AFTER INSERT ON kev BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('k','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_kev_del AFTER DELETE ON kev BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('k','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_kev_upd AFTER UPDATE ON kev BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('k','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER rowcols_epss_ins AFTER INSERT ON epss BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('e','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_epss_del AFTER DELETE ON epss BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('e','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER rowcols_epss_upd AFTER UPDATE ON epss BEGIN
    INSERT INTO rowcols_dirty(kind,key,ver) VALUES('e','',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
