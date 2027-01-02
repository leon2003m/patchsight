-- memo_ver: write counters for the kept reads (internal/store/memover.go, docs/SCALE.md section 22).
-- PRAGMA data_version says only that some commit happened. These counters say which table (kind 't', key the
-- table name) or which host of a host table (kind = the table name, key the host) was written, so a kept read
-- stays valid when the commit wrote tables it does not read, or hosts it does not hold. Triggers count every
-- insert, delete and update, so no writer can forget it. A table that has no trigger here is not tracked:
-- a read that names it is kept by data_version only (TestMemoVerTriggersCoverTables lists the tables).
-- Trigger names: mvt_<table>_<op> for a table counter, mvh_<table>_<op> for a counter by host.
CREATE TABLE memo_ver (
    kind TEXT NOT NULL,
    key  TEXT NOT NULL,
    ver  INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID, STRICT;

-- host tables: one counter for each host
CREATE TRIGGER mvh_finding_groups_ins AFTER INSERT ON finding_groups BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_groups',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_groups_del AFTER DELETE ON finding_groups BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_groups',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_groups_upd AFTER UPDATE ON finding_groups BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_groups',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_groups',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER mvh_funnel_units_ins AFTER INSERT ON funnel_units BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('funnel_units',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_funnel_units_del AFTER DELETE ON funnel_units BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('funnel_units',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_funnel_units_upd AFTER UPDATE ON funnel_units BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('funnel_units',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'funnel_units',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

-- table counters: the image side (a scan of a host does not write it)
CREATE TRIGGER mvt_image_findings_ins AFTER INSERT ON image_findings BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_findings',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_image_findings_del AFTER DELETE ON image_findings BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_findings',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_image_findings_upd AFTER UPDATE ON image_findings BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_findings',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER mvt_containers_ins AFTER INSERT ON containers BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','containers',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_containers_del AFTER DELETE ON containers BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','containers',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_containers_upd AFTER UPDATE ON containers BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','containers',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

CREATE TRIGGER mvt_image_scans_ins AFTER INSERT ON image_scans BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_scans',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_image_scans_del AFTER DELETE ON image_scans BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_scans',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_image_scans_upd AFTER UPDATE ON image_scans BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','image_scans',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

-- hosts: a read of the tenant scope looks at name and tenant_id only (hostScopeSQL); the other columns
-- (scan times, flags) change with every scan and must not count
CREATE TRIGGER mvt_hosts_ins AFTER INSERT ON hosts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','hosts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_hosts_del AFTER DELETE ON hosts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','hosts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_hosts_upd AFTER UPDATE OF name,tenant_id ON hosts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','hosts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

-- more tables that the kept reads name
CREATE TRIGGER mvh_finding_group_counts_ins AFTER INSERT ON finding_group_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_group_counts',NEW.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_group_counts_del AFTER DELETE ON finding_group_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_group_counts',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvh_finding_group_counts_upd AFTER UPDATE ON finding_group_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('finding_group_counts',OLD.host,1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
    INSERT INTO memo_ver(kind,key,ver) SELECT 'finding_group_counts',NEW.host,1 WHERE NEW.host IS NOT OLD.host ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_kev_ins AFTER INSERT ON kev BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','kev',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_kev_del AFTER DELETE ON kev BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','kev',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_kev_upd AFTER UPDATE ON kev BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','kev',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_epss_ins AFTER INSERT ON epss BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','epss',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_epss_del AFTER DELETE ON epss BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','epss',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_epss_upd AFTER UPDATE ON epss BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','epss',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_host_ids_ins AFTER INSERT ON host_ids BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','host_ids',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_host_ids_del AFTER DELETE ON host_ids BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','host_ids',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_host_ids_upd AFTER UPDATE ON host_ids BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','host_ids',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_counts_ins AFTER INSERT ON digest_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_counts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_counts_del AFTER DELETE ON digest_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_counts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_counts_upd AFTER UPDATE ON digest_counts BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_counts',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_act_ins AFTER INSERT ON digest_act BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_act',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_act_del AFTER DELETE ON digest_act BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_act',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_digest_act_upd AFTER UPDATE ON digest_act BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','digest_act',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;

-- the search dictionary (the full text table vuln_search follows it through triggers)
CREATE TRIGGER mvt_vuln_search_terms_ins AFTER INSERT ON vuln_search_terms BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','vuln_search_terms',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_vuln_search_terms_del AFTER DELETE ON vuln_search_terms BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','vuln_search_terms',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
CREATE TRIGGER mvt_vuln_search_terms_upd AFTER UPDATE ON vuln_search_terms BEGIN
    INSERT INTO memo_ver(kind,key,ver) VALUES('t','vuln_search_terms',1) ON CONFLICT(kind,key) DO UPDATE SET ver=ver+1;
END;
