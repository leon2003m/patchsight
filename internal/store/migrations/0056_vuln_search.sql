-- Deduplicate terms across hosts, image versions and digests. The search index
-- yields candidate CVEs only: row LIKE predicates and host scope remain the
-- authority. Historical terms are harmless false positives, never results.
CREATE TABLE vuln_search_terms (
 id INTEGER PRIMARY KEY,
 vuln_id TEXT NOT NULL,
 term TEXT NOT NULL,
 UNIQUE(vuln_id,term)
) STRICT;
CREATE VIRTUAL TABLE vuln_search USING fts5(term, content='vuln_search_terms', content_rowid='id', tokenize='trigram');
CREATE TRIGGER vuln_search_insert AFTER INSERT ON vuln_search_terms BEGIN
 INSERT INTO vuln_search(rowid,term) VALUES(new.id,new.term);
END;
CREATE TRIGGER vuln_search_delete AFTER DELETE ON vuln_search_terms BEGIN
 INSERT INTO vuln_search(vuln_search,rowid,term) VALUES('delete',old.id,old.term);
END;
INSERT OR IGNORE INTO vuln_search_terms(vuln_id,term)
 SELECT vuln_id,vuln_id FROM finding_groups UNION SELECT vuln_id,title FROM finding_groups
 UNION SELECT vuln_id,binaries FROM finding_groups UNION SELECT vuln_id,source_name FROM finding_groups
 UNION SELECT vuln_id,vuln_id FROM image_findings UNION SELECT vuln_id,title FROM image_findings
 UNION SELECT vuln_id,pkg FROM image_findings;
