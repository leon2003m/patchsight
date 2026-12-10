package store

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// histOpenOracle is the list as HistoryOpenCVEsOnDay computed it before hist_open_cache: a
// join of every life with its host, two passes (the total, then the groups).
func histOpenOracle(t *testing.T, s *Store, sc Scope, end int64, sortKey string, desc bool, limit, offset int) ([]HistOpenCVE, int) {
	t.Helper()
	const cte = `WITH d AS (
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_open_cover JOIN hist_hosts h ON h.id=l.host_id
  WHERE l.closed_at IS NULL AND l.opened_at<=?1 AND ?2>=0 AND ` + histScopeCond + ` AND (h.gone_at IS NULL OR h.gone_at>?1)
 UNION ALL
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_closed JOIN hist_hosts h ON h.id=l.host_id
  WHERE l.closed_at>?1 AND l.opened_at<=?1 AND ?2>=0 AND ` + histScopeCond + ` AND (h.gone_at IS NULL OR h.gone_at>?1))
`
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	var total int
	if err := s.db.QueryRow(cte+`SELECT COUNT(DISTINCT vuln_id) FROM d`, end, 0, sc.json()).Scan(&total); err != nil {
		t.Fatal(err)
	}
	rows, err := queryAll(context.Background(), s.db, cte+`SELECT vuln_id, MIN(sevrank), COUNT(DISTINCT host_id), COUNT(DISTINCT gs), MIN(opened_at) FROM d
 GROUP BY vuln_id ORDER BY `+HistOpenCVESorts[sortKey]+` `+dir+`, vuln_id LIMIT ?4 OFFSET ?5`,
		func(r *sql.Rows, v *HistOpenCVE) error {
			return r.Scan(&v.Vuln, &v.SevRank, &v.Hosts, &v.Packages, &v.FirstOpened)
		}, end, 0, sc.json(), limit, offset)
	if err != nil {
		t.Fatal(err)
	}
	return rows, total
}

// histOpenCompare checks every sort, direction and some pages of one scope and end against the oracle.
func histOpenCompare(t *testing.T, s *Store, sc Scope, end int64, wantCached bool) {
	t.Helper()
	ctx := context.Background()
	for sortKey := range HistOpenCVESorts {
		for _, desc := range []bool{false, true} {
			for _, pg := range [][2]int{{50, 0}, {7, 10000}} {
				got, n, err := s.HistoryOpenCVEsOnDay(ctx, sc, end, sortKey, desc, pg[0], pg[1])
				if err != nil {
					t.Fatal(err)
				}
				want, wn := histOpenOracle(t, s, sc, end, sortKey, desc, pg[0], pg[1])
				if n != wn || !reflect.DeepEqual(got, want) {
					t.Fatalf("scope %+v end %d sort %s desc %v page %v: got %d rows total %d, want %d rows total %d\n got %+v\nwant %+v",
						sc, end, sortKey, desc, pg, len(got), n, len(want), wn, got, want)
				}
			}
		}
	}
	if _, _, ok, err := s.histOpenCached(ctx, sc, end, "hosts", true, 1, 0); err != nil || ok != wantCached {
		t.Fatalf("scope %+v end %d: cache used %v (error %v), want %v", sc, end, ok, err, wantCached)
	}
}

func newHistOpenStore(t *testing.T, seed int64) (*Store, int64) {
	t.Helper()
	s := open(t)
	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC).Unix()
	s.now = func() time.Time { return time.Unix(base, 0) }
	seedHistLives(t, s, 30, 350, 25, 15, base, seed)
	return s, base
}

// TestHistOpenCacheEquivalence: after random changes of lives and hosts (a life opened, closed, deleted,
// moved, its severity changed; a host leaving or coming back), the list of every day, every scope, every
// sort and page equals the old computation, whether it comes from the cache or from the lives.
func TestHistOpenCacheEquivalence(t *testing.T) {
	t.Parallel()
	for seed := int64(1); seed <= 2; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			s, base := newHistOpenStore(t, seed)
			ctx := context.Background()
			rng := rand.New(rand.NewSource(seed))
			ends := []int64{base, base + 9999, base - 3*86400 + 86399, base - 40*86400, base - 150*86400 + 777, base - 500*86400}
			scopes := []Scope{AllScope, TenantScope("t1"), TenantScope("t2", "t3"), TenantScope("none")}
			exec := func(q string, args ...any) {
				if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			mutate := func() {
				for i := 0; i < 25; i++ {
					at := base - int64(rng.Intn(420*86400))
					switch rng.Intn(9) {
					case 0:
						exec(`INSERT OR IGNORE INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, opened_at, opened_after, present_since)
 VALUES (?,?,?,?,?,?,?,0,?,?,?,0,0)`, 1+rng.Intn(30), "deb", fmt.Sprintf("CVE-%d", rng.Intn(28)), fmt.Sprintf("src%d", rng.Intn(15)), "p", "1", rng.Intn(5), at, "", at)
					case 1, 2:
						exec(`UPDATE finding_life SET closed_at=?, reason=1 WHERE id=(SELECT id FROM finding_life WHERE closed_at IS NULL AND opened_at<? ORDER BY random() LIMIT 1)`, at, at)
					case 3:
						exec(`UPDATE finding_life SET sevrank=? WHERE id=(SELECT id FROM finding_life ORDER BY random() LIMIT 1)`, rng.Intn(5))
					case 4:
						exec(`DELETE FROM finding_life WHERE id=(SELECT id FROM finding_life ORDER BY random() LIMIT 1)`)
					case 5:
						exec(`UPDATE hist_hosts SET gone_at=? WHERE id=?`, at, 1+rng.Intn(30))
					case 6:
						exec(`UPDATE hist_hosts SET gone_at=NULL WHERE id=?`, 1+rng.Intn(30))
					case 7:
						exec(`UPDATE finding_life SET opened_at=MIN(opened_at, ?) WHERE id=(SELECT id FROM finding_life ORDER BY random() LIMIT 1)`, at)
					case 8:
						exec(`UPDATE OR IGNORE finding_life SET closed_at=NULL, reason=NULL WHERE id=(SELECT id FROM finding_life WHERE closed_at IS NOT NULL ORDER BY random() LIMIT 1)`)
					}
				}
			}
			for round := 0; round < 2; round++ {
				for _, e := range ends {
					for _, sc := range scopes {
						if err := s.EnsureHistOpen(ctx, sc, e); err != nil {
							t.Fatal(err)
						}
					}
				}
				// the cache keeps 24 entries: all of ends and scopes fit
				for _, e := range ends {
					for _, sc := range scopes {
						histOpenCompare(t, s, sc, e, true)
					}
				}
				mutate()
				// right after a change an entry is either dropped or still right
				for _, e := range ends {
					for _, sc := range scopes {
						histOpenCompare(t, s, sc, e, cachedNow(t, s, sc, e))
					}
				}
			}
			if bad, err := s.VerifyAggregates(ctx); err != nil || len(bad) != 0 {
				t.Fatalf("VerifyAggregates: %v %v", bad, err)
			}
		})
	}
}

func cachedNow(t *testing.T, s *Store, sc Scope, end int64) bool {
	t.Helper()
	_, _, ok, err := s.histOpenCached(context.Background(), sc, end, "hosts", true, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestHistOpenCacheInvalidation: a change now keeps the entries of earlier days, a change in the past
// drops the entries from its time on, and a stale entry is rebuilt, not served.
func TestHistOpenCacheInvalidation(t *testing.T) {
	t.Parallel()
	s, base := newHistOpenStore(t, 9)
	ctx := context.Background()
	old, mid := base-100*86400, base-10*86400
	for _, e := range []int64{old, mid, base} {
		if err := s.EnsureHistOpen(ctx, AllScope, e); err != nil {
			t.Fatal(err)
		}
	}
	// a life that is fixed now: the latest state changes, the days before do not
	if _, err := s.db.ExecContext(ctx, `UPDATE finding_life SET closed_at=?, reason=1 WHERE id=(SELECT id FROM finding_life WHERE closed_at IS NULL AND opened_at<? LIMIT 1)`, base-60, mid); err != nil {
		t.Fatal(err)
	}
	if !cachedNow(t, s, AllScope, old) || !cachedNow(t, s, AllScope, mid) || cachedNow(t, s, AllScope, base) {
		t.Errorf("a close now: old %v mid %v latest %v", cachedNow(t, s, AllScope, old), cachedNow(t, s, AllScope, mid), cachedNow(t, s, AllScope, base))
	}
	// a life opened 50 days ago (backfill): the entries from that day on go
	if _, err := s.db.ExecContext(ctx, `INSERT INTO finding_life(host_id, ecosystem, vuln_id, gs, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, opened_at, opened_after, present_since)
 VALUES (1,'deb','CVE-new','gs-new','p','1',1,0,0,'',?,0,0)`, base-50*86400); err != nil {
		t.Fatal(err)
	}
	if !cachedNow(t, s, AllScope, old) || cachedNow(t, s, AllScope, mid) {
		t.Errorf("an insert 50 days ago: old %v mid %v", cachedNow(t, s, AllScope, old), cachedNow(t, s, AllScope, mid))
	}
	if err := s.EnsureHistOpen(ctx, AllScope, mid); err != nil {
		t.Fatal(err)
	}
	histOpenCompare(t, s, AllScope, mid, true)
	// more entries than the cache keeps: the oldest built go, the newest stays
	if err := s.EnsureHistOpen(ctx, AllScope, base); err != nil {
		t.Fatal(err)
	}
	last := int64(0)
	for i := 0; i < histOpenKeep+3; i++ {
		last = base - int64(i+1)*3600 - 1000
		if err := s.EnsureHistOpen(ctx, AllScope, last); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_open_meta`).Scan(&n); err != nil || n != histOpenKeep {
		t.Errorf("meta rows %d (%v), want %d", n, err, histOpenKeep)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM hist_open_cache c WHERE NOT EXISTS (SELECT 1 FROM hist_open_meta m WHERE m.scope=c.scope AND m.end_key=c.end_key)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("orphan rows %d (%v)", n, err)
	}
	if !cachedNow(t, s, AllScope, last) || cachedNow(t, s, AllScope, base) {
		t.Error("the newest entry must stay and the oldest must go")
	}
	// a host that moves to another tenant drops every entry (the tenant lists change)
	if err := s.EnsureHistOpen(ctx, TenantScope("t1"), last); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hist_hosts SET tenant_id='t2' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if cachedNow(t, s, TenantScope("t1"), last) || cachedNow(t, s, AllScope, last) {
		t.Error("a tenant move left an entry")
	}
	if err := s.EnsureHistOpen(ctx, AllScope, base); err != nil {
		t.Fatal(err)
	}
	// a corrupt entry is found by VerifyAggregates
	if _, err := s.db.ExecContext(ctx, `UPDATE hist_open_cache SET hosts=hosts+1 WHERE scope='null' AND end_key=-1 AND vuln_id=(SELECT MIN(vuln_id) FROM hist_open_cache WHERE scope='null' AND end_key=-1)`); err != nil {
		t.Fatal(err)
	}
	if bad, err := s.VerifyAggregates(ctx); err != nil || len(bad) == 0 {
		t.Errorf("VerifyAggregates did not find the corrupt entry: %v %v", bad, err)
	}
}
