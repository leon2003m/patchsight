package store

import (
	"fmt"
	"sort"
	"testing"
	"time"
)

// TestHistoryCVEMatchesAsOf: the page-level read (the series behind the CVE
// timeline) equals the date-D answer of HistoryAsOf, which TestHistoryOracle
// proves against the true state: the number of affected hosts and containers at
// D is the number of Open hosts and containers of the fleet answer.
func TestHistoryCVEMatchesAsOf(t *testing.T) {
	t.Parallel()
	for _, seed := range []int64{1, 2, 3, 4, 5} {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			w := runOracle(t, seed, 300)
			scopes := []Scope{AllScope, TenantScope("t1"), TenantScope("t2", "nope"), TenantScope("nope")}
			nonzero := 0
			for cve := 0; cve < orCVEs; cve++ {
				for _, mode := range []HistMode{HistKnown, HistExposed} {
					for _, sc := range scopes {
						tl, err := w.s.HistoryCVE(w.ctx, sc, orCVEID(cve), mode)
						if err != nil {
							t.Fatal(err)
						}
						for n := 0; n < 25; n++ {
							d := w.randDate()
							as, err := w.s.HistoryAsOf(w.ctx, sc, HistAsOfQuery{Vuln: orCVEID(cve), At: time.Unix(d, 0), Mode: mode})
							if err != nil {
								t.Fatal(err)
							}
							var wh, wc int
							for _, h := range as.Hosts {
								if h.State == HistOpen {
									wh++
								}
							}
							for _, c := range as.Containers {
								if c.State == HistOpen {
									wc++
								}
							}
							gh, gc := tl.At(d)
							if gh != wh || gc != wc {
								t.Fatalf("%s mode=%s scope=%v D=%d: series %d hosts %d containers, asof %d hosts %d containers", orCVEID(cve), mode, sc, d, gh, gc, wh, wc)
							}
							if wh+wc > 0 {
								nonzero++
							}
						}
						// the day buckets are the exact series at the end of each bucket
						for _, day := range tl.Days {
							h, c := tl.At(day.Day + int64(tl.StepEvery)*86400 - 1)
							if day.Hosts != h || day.Containers != c {
								t.Fatalf("bucket %d: %+v vs %d %d", day.Day, day, h, c)
							}
						}
						if len(tl.Days) > 0 && (tl.OpenHosts != tl.Days[len(tl.Days)-1].Hosts || tl.OpenContainers != tl.Days[len(tl.Days)-1].Containers) {
							t.Fatalf("open now %d/%d vs last bucket %+v", tl.OpenHosts, tl.OpenContainers, tl.Days[len(tl.Days)-1])
						}
						if sc.Empty() || (len(sc.Tenants) == 1 && sc.Tenants[0] == "nope") {
							if tl.Found || len(tl.Days) != 0 {
								t.Fatalf("foreign scope sees %+v", tl)
							}
						}
					}
				}
			}
			if nonzero < 100 {
				t.Fatalf("test too weak: %d non-empty answers", nonzero)
			}
		})
	}
}

// TestHistoryCVESummaryAndLives checks the summary numbers and the lives tables
// against plain SQL over the history tables.
func TestHistoryCVESummaryAndLives(t *testing.T) {
	t.Parallel()
	w := runOracle(t, 3, 300)
	for cve := 0; cve < orCVEs; cve++ {
		id := orCVEID(cve)
		tl, err := w.s.HistoryCVE(w.ctx, AllScope, id, HistKnown)
		if err != nil {
			t.Fatal(err)
		}
		nLives := histCount(t, w.s, `SELECT COUNT(*) FROM finding_life WHERE vuln_id='`+id+`'`)
		nImg := histCount(t, w.s, `SELECT COUNT(*) FROM image_life WHERE vuln_id='`+id+`'`)
		if tl.Found != (nLives+nImg > 0) {
			t.Fatalf("%s found=%v lives=%d img=%d", id, tl.Found, nLives, nImg)
		}
		if tl.Found {
			var first int64
			if err := w.s.db.QueryRow(`SELECT MIN(t) FROM (SELECT MIN(opened_at) t FROM finding_life WHERE vuln_id='` + id + `' UNION ALL SELECT MIN(opened_at) FROM image_life WHERE vuln_id='` + id + `')`).Scan(&first); err != nil {
				t.Fatal(err)
			}
			if first != tl.FirstSeen {
				t.Fatalf("%s first seen %d want %d", id, tl.FirstSeen, first)
			}
			if tl.PeakHosts > tl.EverHosts || tl.PeakContainers > tl.EverContainers {
				t.Fatalf("%s peak above ever: %+v", id, tl)
			}
		}
		var ref []int64
		for _, k := range []string{"bogus", "host", "installed", "opened", "pkg", "present", "closed", "reason"} {
			for _, desc := range []bool{false, true} {
				var all []HistCVEHostRow
				for off := 0; ; off += 2 { // page by 2 to prove paging is stable
					rows, total, err := w.s.HistoryCVEHostLives(w.ctx, AllScope, id, k, desc, 2, off)
					if err != nil {
						t.Fatal(err)
					}
					if total != nLives {
						t.Fatalf("%s total %d want %d", id, total, nLives)
					}
					if len(rows) == 0 {
						break
					}
					all = append(all, rows...)
				}
				if len(all) != nLives {
					t.Fatalf("%s sort %s: %d rows want %d", id, k, len(all), nLives)
				}
				var ids []int64
				for _, r := range all {
					ids = append(ids, r.LifeID)
				}
				if k == "host" || k == "opened" {
					want := w.s.histSortedHostLives(t, id, k, desc)
					if fmt.Sprint(want) != fmt.Sprint(ids) {
						t.Fatalf("%s sort %s desc=%v order %v want %v", id, k, desc, ids, want)
					}
				}
				sorted := append([]int64(nil), ids...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
				if ref == nil {
					ref = sorted
				}
				if fmt.Sprint(sorted) != fmt.Sprint(ref) {
					t.Fatalf("%s sort %s changes the row set", id, k)
				}
			}
		}
		nDeploy := histCount(t, w.s, `SELECT COUNT(DISTINCT d.id) FROM image_life i JOIN container_deploy d ON d.digest_id=i.digest_id WHERE i.vuln_id='`+id+`'`)
		for _, k := range []string{"host", "container", "repo", "from", "since", "until", "packages", ""} {
			for _, desc := range []bool{false, true} {
				for _, mode := range []HistMode{HistKnown, HistExposed} {
					rows, total, err := w.s.HistoryCVEContainerLives(w.ctx, AllScope, id, mode, k, desc, 500, 0)
					if err != nil {
						t.Fatal(err)
					}
					if total != nDeploy || len(rows) != nDeploy {
						t.Fatalf("%s containers sort %q: total %d rows %d want %d", id, k, total, len(rows), nDeploy)
					}
				}
			}
		}
		// the tenants partition the table
		var sum int
		for _, sc := range []Scope{TenantScope("t1"), TenantScope("t2")} {
			_, n, err := w.s.HistoryCVEHostLives(w.ctx, sc, id, "", false, 5, 0)
			if err != nil {
				t.Fatal(err)
			}
			sum += n
		}
		if sum != nLives {
			t.Fatalf("%s tenants %d of %d lives", id, sum, nLives)
		}
		if _, n, _ := w.s.HistoryCVEHostLives(w.ctx, TenantScope("nope"), id, "", false, 5, 0); n != 0 {
			t.Fatalf("foreign scope sees %d lives", n)
		}
	}
}

func (s *Store) histSortedHostLives(t *testing.T, vuln, key string, desc bool) []int64 {
	t.Helper()
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	col := map[string]string{"host": "h.name", "opened": "l.opened_at"}[key]
	rows, err := s.db.Query(`SELECT l.id FROM finding_life l JOIN hist_hosts h ON h.id=l.host_id WHERE l.vuln_id=? ORDER BY `+col+` `+dir+`, l.id `+dir, vuln)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// TestHistoryDay: the day view equals daily_host_counts, lists gap hosts as
// unknown (never clean) and hosts that came after an older snapshot as unknown.
func TestHistoryDay(t *testing.T) {
	t.Parallel()
	w := runOracle(t, 4, 300)
	w.clock = w.clock.Add(3 * 24 * time.Hour)
	w.snapshot()
	w.hostScan()
	if _, err := w.s.SnapshotDaily(w.ctx); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{w.clock, w.clock.Add(-24 * time.Hour), time.Unix(w.start, 0).Add(2 * time.Hour), time.Unix(w.start-86400*3, 0)} {
		day, err := w.s.HistoryDay(w.ctx, AllScope, at)
		if err != nil {
			t.Fatal(err)
		}
		if day.SnapshotDay == 0 {
			if n := histCount(t, w.s, fmt.Sprintf(`SELECT COUNT(*) FROM daily_host_counts WHERE day<=%d`, histDay(at.Unix()))); n != 0 {
				t.Fatalf("no snapshot found for %v although %d rows exist", at, n)
			}
			if len(day.Hosts) != 0 {
				t.Fatalf("hosts without a snapshot: %d", len(day.Hosts))
			}
			continue
		}
		var want int
		if err := w.s.db.QueryRow(`SELECT COALESCE(SUM(n),0) FROM daily_host_counts WHERE day=? AND loc=0`, day.SnapshotDay/86400).Scan(&want); err != nil {
			t.Fatal(err)
		}
		var got, tiers, sevs int
		for _, h := range day.Hosts {
			got += h.HostTotal
			for _, n := range h.Tier {
				tiers += n
			}
			for _, n := range h.Sev {
				sevs += n
			}
			if h.State == HistClean && h.HostTotal+h.CtrTotal > 0 {
				t.Fatalf("clean with counts: %+v", h)
			}
			if h.State == HistUnknown && h.Gap == "" {
				t.Fatalf("unknown without a reason: %+v", h)
			}
		}
		if got > want || sevs != got || tiers > got {
			t.Fatalf("at %v: counts %d (tiers %d sev %d) vs table %d", at, got, tiers, sevs, want)
		}
	}
	// tenants partition the hosts; a foreign scope sees nothing
	all, _ := w.s.HistoryDay(w.ctx, AllScope, w.clock)
	n := 0
	for _, sc := range []Scope{TenantScope("t1"), TenantScope("t2")} {
		x, err := w.s.HistoryDay(w.ctx, sc, w.clock)
		if err != nil {
			t.Fatal(err)
		}
		n += len(x.Hosts)
	}
	if n != len(all.Hosts) {
		t.Fatalf("tenants %d hosts of %d", n, len(all.Hosts))
	}
	if x, _ := w.s.HistoryDay(w.ctx, TenantScope("nope"), w.clock); len(x.Hosts) != 0 {
		t.Fatalf("foreign scope: %d hosts", len(x.Hosts))
	}
}
