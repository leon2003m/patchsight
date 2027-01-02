-- image_findings.tier_rank becomes a STORED generated column (it was VIRTUAL since
-- migration 0073). A virtual tier rank is computed again for every row that a read
-- touches: on 800k image findings that is 0.7 s of CPU for one scan of the table, and
-- every search, keyed sort and class read scans it. A stored column is written once with
-- the row (the index image_findings_order stored the value already, so a write costs
-- no more than before). SQLite cannot change a virtual column into a stored one, so the
-- table is rebuilt, as finding_groups was in migration 0073. The derived tables hold no
-- tier rank of their own that depends on this column's kind: nothing else changes.

DROP INDEX image_findings_agg;
DROP INDEX image_findings_pkg;
DROP INDEX image_findings_vexl;
DROP INDEX image_findings_vuln;
DROP INDEX image_findings_order;
DROP INDEX image_findings_kev;
ALTER TABLE image_findings RENAME TO image_findings_old;
CREATE TABLE image_findings (
    digest        TEXT NOT NULL REFERENCES image_scans(digest) ON DELETE CASCADE,
    pkg           TEXT NOT NULL,
    installed     TEXT NOT NULL,
    vuln_id       TEXT NOT NULL,
    severity      TEXT NOT NULL,       -- CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    fixed_version TEXT NOT NULL,       -- '' = no fix available
    status        TEXT NOT NULL,
    title         TEXT NOT NULL,
    url           TEXT NOT NULL,
    attack_vector    TEXT NOT NULL DEFAULT 'unknown',
    priv_required    TEXT NOT NULL DEFAULT 'unknown',
    user_interaction TEXT NOT NULL DEFAULT 'unknown',
    impact           TEXT NOT NULL DEFAULT 'unknown',
    remote_unauth    INTEGER NOT NULL DEFAULT 0,
    vex_status    TEXT NOT NULL DEFAULT '',
    vex_statement TEXT NOT NULL DEFAULT '',
    vex_source    TEXT NOT NULL DEFAULT '',
    vex_url       TEXT NOT NULL DEFAULT '',
    sevrank INTEGER GENERATED ALWAYS AS (CASE severity
        WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END) VIRTUAL,
    impact_rank INTEGER GENERATED ALWAYS AS (CASE impact
        WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
        WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END) VIRTUAL,
    hasfix INTEGER GENERATED ALWAYS AS (fixed_version<>'') VIRTUAL,
    kev INTEGER NOT NULL DEFAULT 0,
    tier_rank INTEGER GENERATED ALWAYS AS (CASE
        WHEN attack_vector='network' AND priv_required NOT IN ('low','high')
          AND (impact IN ('code-exec','auth-bypass','memory-corruption') OR (impact='info-leak' AND severity<>'LOW'))
          THEN (CASE WHEN fixed_version='' AND kev=0 THEN 3 ELSE 0 END)
        WHEN attack_vector NOT IN ('network','adjacent','local','physical')
          OR impact NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN attack_vector='network' THEN 1
        WHEN impact='info-leak' THEN 1
        WHEN impact IN ('dos','other') THEN 2
        WHEN severity='LOW' THEN 2
        WHEN attack_vector='local' AND impact='privesc' AND severity='MEDIUM' THEN 2
        ELSE 1 END) STORED,
    PRIMARY KEY (digest, vuln_id, pkg, installed)
) STRICT;
INSERT INTO image_findings(digest,pkg,installed,vuln_id,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,kev)
SELECT digest,pkg,installed,vuln_id,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,kev
FROM image_findings_old ORDER BY digest,vuln_id,pkg,installed;
DROP TABLE image_findings_old;
CREATE INDEX image_findings_agg ON image_findings(digest, severity, impact, remote_unauth);
CREATE INDEX image_findings_pkg ON image_findings(pkg, digest);
CREATE INDEX image_findings_vexl ON image_findings(digest) WHERE vex_status IN ('not_affected','fixed');
CREATE INDEX image_findings_vuln ON image_findings(vuln_id,pkg,vex_status,digest);
CREATE INDEX image_findings_order ON image_findings(digest, tier_rank, sevrank, remote_unauth DESC, impact_rank, pkg, vuln_id, installed);
CREATE INDEX image_findings_kev ON image_findings(digest) WHERE kev=1;
