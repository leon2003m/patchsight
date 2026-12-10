package store

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"
)

// oracleWeekly is the pre-rollup read of HistoryTrends: opened and fixed per week
// from daily_host_activity, joined to hist_hosts for the scope.
func oracleWeekly(t *testing.T, s *Store, sc Scope, d0, d1 int64) map[int64][2]int {
	t.Helper()
	rows, err := s.db.Query(`SELECT (a.day + 3) / 7, SUM(a.opened), SUM(a.fixed) FROM daily_host_activity a
 WHERE a.day >= ?1 AND a.day < ?2 AND `+histHostIn("a.host_id", "?3")+` GROUP BY 1`, d0, d1, sc.json())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[int64][2]int{}
	for rows.Next() {
		var wk int64
		var o, f int
		if err := rows.Scan(&wk, &o, &f); err != nil {
			t.Fatal(err)
		}
		out[wk] = [2]int{o, f}
	}
	return out
}

// TestHistoryTrendsWeeklyRollup: random inserts, upserts, updates and deletes of
// daily_host_activity, a recount and a tenant move; the weekly rollup stays equal
// to the daily sums (VerifyHistory) and HistoryTrends returns the same
// opened/fixed per week as the old daily SQL for every scope and range.
func TestHistoryTrendsWeeklyRollup(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "a1", "a2", "b1", "c1")
	rng := rand.New(rand.NewSource(7))
	hosts := []string{"a1", "a2", "b1", "c1"}
	tenants := []string{"a", "a", "b", "c"}
	for i, h := range hosts {
		if _, err := e.s.db.Exec(`UPDATE hist_hosts SET tenant_id=? WHERE name=?`, tenants[i], h); err != nil {
			t.Fatal(err)
		}
	}
	mon := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC).Unix()
	d0 := mon / 86400
	if _, err := e.s.db.Exec(`INSERT INTO history_state(k,v) VALUES ('recording_since', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, strconv.FormatInt(mon, 10)); err != nil {
		t.Fatal(err)
	}
	days := int64(120)
	fields := []string{"pkg_changed", "opened", "fixed", "removed", "db_closed", "deploys"}
	for i := 0; i < 600; i++ {
		day, h := d0+rng.Int63n(days), e.hostID(hosts[rng.Intn(len(hosts))])
		switch rng.Intn(10) {
		case 0:
			if _, err := e.s.db.Exec(`UPDATE daily_host_activity SET day = ?, opened = opened + 1 WHERE day = ?2 AND host_id = ?3
 AND NOT EXISTS (SELECT 1 FROM daily_host_activity WHERE day = ?1 AND host_id = ?3)`, d0+rng.Int63n(days), day, h); err != nil {
				t.Fatal(err)
			}
		case 1:
			if _, err := e.s.db.Exec(`DELETE FROM daily_host_activity WHERE day = ? AND host_id = ?`, day, h); err != nil {
				t.Fatal(err)
			}
		case 2:
			if _, err := e.s.db.Exec(`UPDATE daily_host_activity SET fixed = fixed + 2 WHERE host_id = ? AND day BETWEEN ? AND ?`, h, day, day+10); err != nil {
				t.Fatal(err)
			}
		default:
			tx, err := e.s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if err := bumpActivity(e.ctx, tx, day, h, fields[rng.Intn(len(fields))], 1+rng.Intn(3)); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	}
	compared := 0
	check := func(stage string) {
		t.Helper()
		bad, err := e.s.VerifyHistory(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range bad {
			if strings.HasPrefix(b, "weekly_host_activity") {
				t.Fatalf("%s: %s", stage, b)
			}
		}
		scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("c"), TenantScope("a", "c"), TenantScope("zz")}
		ranges := [][2]int64{{0, 0}, {mon, mon + 30*86400}, {mon + 3*86400, mon + 50*86400 + 5}, {mon + 7*86400 - 1, mon + 7*86400 + 1}, {mon + 60*86400, mon + 400*86400}, {mon - 90*86400, mon + 7*86400}}
		for _, sc := range scopes {
			for _, r := range ranges {
				from, to := r[0], r[1]
				if to == 0 {
					to = mon + 200*86400
				}
				tr, err := e.s.HistoryTrends(e.ctx, sc, from, to)
				if err != nil {
					t.Fatal(err)
				}
				if len(tr.Weeks) == 0 {
					continue
				}
				w0, wl := tr.Weeks[0].Start, tr.Weeks[len(tr.Weeks)-1].Start
				want := oracleWeekly(t, e.s, sc, w0/86400, (wl+7*86400)/86400)
				for _, w := range tr.Weeks {
					g := want[(w.Start/86400+3)/7]
					if w.Opened != g[0] || w.Fixed != g[1] {
						t.Fatalf("%s scope %v range %v week %d: got %d/%d, want %d/%d", stage, sc, r, w.Start, w.Opened, w.Fixed, g[0], g[1])
					}
					compared++
				}
			}
		}
	}
	check("random writes")
	if err := e.s.HistoryRecountActivity(e.ctx); err != nil {
		t.Fatal(err)
	}
	check("after recount")
	// a host that moves to another tenant moves with its whole history
	if _, err := e.s.db.Exec(`UPDATE hist_hosts SET tenant_id='b' WHERE name='a1'`); err != nil {
		t.Fatal(err)
	}
	check("tenant change")
	if compared < 100 {
		t.Fatalf("only %d weeks compared", compared)
	}
}
