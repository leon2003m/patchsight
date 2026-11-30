package store

import (
	"context"
	"database/sql"
)

// imageFindingsByHostSQL counts the image findings of each host (one for every container and
// finding) from image_summary, one row for each digest. The same count from digest_counts read
// every count group of every image (0.25 s at 1.5M findings).
var imageFindingsByHostSQL = `
SELECT c.host, SUM(d.crit + d.high + d.med + d.low + d.unk) FROM containers c
  JOIN image_scans s ON s.digest = c.image_digest AND s.ok = 1
  JOIN image_summary d ON d.digest = c.image_digest
WHERE c.scan_ref <> '' AND ` + hostScopeSQL("c.host", "?1") + ` GROUP BY c.host`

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
