package store

import (
	"context"
	"database/sql"
	"testing"
)

// DecodeCVEAgg (the cells decoder of the diagnostics command) agrees with the
// plain join: per host the cells add up to the findings the rows have.
func TestDecodeCVEAggMatchesRows(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	ids, err := queryAll(ctx, s.db, `SELECT DISTINCT vuln_id FROM cve_agg WHERE sc='*' ORDER BY vuln_id LIMIT 12`, func(r *sql.Rows, x *string) error { return r.Scan(x) })
	if err != nil || len(ids) == 0 {
		t.Fatalf("no cve_agg rows: %v", err)
	}
	for _, id := range ids {
		rows, err := s.DecodeCVEAgg(ctx, id, "*")
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %d rows, %v", id, len(rows), err)
		}
		got := map[string]int64{}
		var total int64
		for _, c := range rows[0].Cells {
			for _, h := range c.Hosts {
				got[h.Host] += h.N
				total += h.N
			}
		}
		if total != rows[0].N || int64(len(got)) != rows[0].Hosts {
			t.Errorf("%s: cells hold %d findings on %d hosts, the row says %d on %d", id, total, len(got), rows[0].N, rows[0].Hosts)
		}
		want := map[string]int64{}
		rs, err := queryAll(ctx, s.db, `SELECT host, COUNT(*) FROM (SELECT host FROM finding_groups WHERE vuln_id=?1
 UNION ALL SELECT c.host FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 JOIN image_findings i ON i.digest=c.image_digest WHERE c.scan_ref<>'' AND i.vuln_id=?1) GROUP BY host`,
			func(r *sql.Rows, x *struct {
				h string
				n int64
			}) error {
				return r.Scan(&x.h, &x.n)
			}, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			want[r.h] = r.n
		}
		if len(want) != len(got) {
			t.Errorf("%s: %d hosts decoded, %d in the rows", id, len(got), len(want))
		}
		for h, n := range want {
			if got[h] != n {
				t.Errorf("%s host %s: %d decoded, %d in the rows", id, h, got[h], n)
			}
		}
	}
	if rows, err := s.DecodeCVEAgg(ctx, "CVE-0000-0000", ""); err != nil || len(rows) != 0 {
		t.Errorf("unknown CVE: %v %v", rows, err)
	}
}
