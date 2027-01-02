package store

import (
	"context"
	"database/sql"
	"strings"
)

// imageFindingsByHostSQL counts the image findings of each host (one for every container and
// finding) from image_summary, one row for each digest. The same count from digest_counts read
// every count group of every image (0.25 s at 1.5M findings).
var imageFindingsByHostSQL = `
SELECT c.host, SUM(d.crit + d.high + d.med + d.low + d.unk) FROM containers c
  JOIN image_scans s ON s.digest = c.image_digest AND s.ok = 1
  JOIN image_summary d ON d.digest = c.image_digest
WHERE c.ref_ok=1 AND ` + hostScopeSQL("c.host", "?1") + ` GROUP BY c.host`

// fillImageFindings sets ImageFindings of every host in the list: the findings of the
// images that its scanned containers run, one set per container (the same count as
// "in container images" on the host page). One grouped read over the containers and
// the stored image counts; no row of a failed scan is counted (it has no counts).
func (s *Store) fillImageFindings(ctx context.Context, sc Scope, hosts []HostSummary) error {
	type row struct {
		host string
		n    int
	}
	rs, err := queryAll(ctx, s.q(), imageFindingsByHostSQL,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.host, &v.n) }, sc.json())
	if err != nil {
		return err
	}
	by := make(map[string]int, len(rs))
	for _, r := range rs {
		by[r.host] = r.n
	}
	for i := range hosts {
		hosts[i].ImageFindings = by[hosts[i].Name]
	}
	return nil
}

// fillImageFixable sets ImageFixable of every host in the list: the findings with a fixed
// version in the images of its scanned containers (one per container and finding), without
// those with a current not_affected assessment. It reads digest_counts (one row group for
// each digest) and the few assessments, like the other image counts of the host rollup.
func (s *Store) fillImageFixable(ctx context.Context, sc Scope, hosts []HostSummary) error {
	type row struct {
		host string
		n    int
	}
	scan := func(r *sql.Rows, v *row) error { return r.Scan(&v.host, &v.n) }
	rs, err := queryAll(ctx, s.q(), `
SELECT c.host, SUM(d.n) FROM containers c
  JOIN image_scans s ON s.digest = c.image_digest AND s.ok = 1
  JOIN digest_counts d ON d.digest = c.image_digest AND d.hasfix = 1
WHERE c.ref_ok=1 AND `+hostScopeSQL("c.host", "?1")+` AND (?2='' OR c.host IN (SELECT value FROM json_each(?2))) GROUP BY c.host`, scan, sc.json(), sc.names)
	if err != nil {
		return err
	}
	by := make(map[string]int, len(rs))
	for _, r := range rs {
		by[r.host] = r.n
	}
	fixedAssessed := strings.Replace(imageAssessedCounts, "GROUP BY c.host, f.severity", "WHERE f.hasfix=1 AND (?2='' OR c.host IN (SELECT value FROM json_each(?2))) GROUP BY c.host", 1)
	as, err := queryAll(ctx, s.q(), `SELECT host, SUM(n) FROM (`+fixedAssessed+`) GROUP BY host`, scan, s.nowStr(), sc.names)
	if err != nil {
		return err
	}
	for _, r := range as {
		by[r.host] -= r.n
	}
	for i := range hosts {
		hosts[i].ImageFixable = by[hosts[i].Name]
	}
	return nil
}
