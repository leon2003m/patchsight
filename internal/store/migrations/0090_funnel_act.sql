-- funnel_act: the act set (CVEs on KEV, or with an EPSS score at the floor) that funnel_units
-- was built with (internal/store/funnel_units.go). A feed write compares the new act set with
-- this table and rewrites only the units of the hosts that have a group of a CVE that entered or
-- left the set. Before, every feed write rebuilt all units (about 30 s on 600k groups), also when
-- the act set had not changed.
CREATE TABLE funnel_act (
    cve TEXT PRIMARY KEY
) WITHOUT ROWID, STRICT;

-- Units that are valid now stay valid: the table is filled with the act set they were built with
-- (the floor that cve_agg was written with is in summary_state). Units that are stale, or whose
-- floor is not known, stay stale and are built at the next start.
INSERT INTO funnel_act(cve)
SELECT cve FROM (
  SELECT cve FROM kev
  UNION
  SELECT cve FROM epss WHERE score > 0 AND score >= (SELECT CAST(v AS REAL) FROM summary_state WHERE k = 'epss_floor'))
WHERE (SELECT v FROM summary_state WHERE k = 'funnel') = 'ok' AND EXISTS (SELECT 1 FROM summary_state WHERE k = 'epss_floor');
UPDATE summary_state SET v = 'stale' WHERE k = 'funnel' AND NOT EXISTS (SELECT 1 FROM summary_state WHERE k = 'epss_floor');
