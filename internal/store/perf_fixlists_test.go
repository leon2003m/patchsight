package store

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
)

// perfStore opens the private copy of the bench database (PW_PERF_SCALE_DB) with a read pool, the clock at the newest host
// write, and returns the biggest CVE and the biggest tenant.
func perfStore(t *testing.T) (st *Store, id, tenant string, closeFn func()) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	w.SetParkDays(30)
	var last string
	_ = w.db.QueryRow(`SELECT COALESCE(MAX(updated_at),'') FROM hosts`).Scan(&last)
	if ts, err := time.Parse(time.RFC3339, last); err == nil {
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	_ = w.db.QueryRow(`SELECT vuln_id FROM cve_agg WHERE sc='*' ORDER BY n DESC LIMIT 1`).Scan(&id)
	_ = w.db.QueryRow(`SELECT tenant_id FROM hosts WHERE tenant_id<>'' GROUP BY tenant_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&tenant)
	st, err = OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	st.SetClock(w.now)
	return st, id, tenant, func() { st.Close(); w.Close() }
}

// perfMeasure runs fn n times and returns the median and the p95 (the second largest of 20 runs).
func perfMeasure(t *testing.T, n int, fn func() error) (med, p95 time.Duration) {
	var ds []time.Duration
	for i := 0; i < n; i++ {
		t0 := time.Now()
		if err := fn(); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(t0))
	}
	slices.Sort(ds)
	return ds[n/2], ds[min(n-1, n*95/100)]
}

// TestPerfFixTables times the table parts of /fix (the funnel with its two sorted pages, without the headline of the page)
// for every sort, both directions, all hosts and the biggest tenant (PW_PERF_SCALE_DB, a private copy).
func TestPerfFixTables(t *testing.T) {
	st, _, tenant, done := perfStore(t)
	defer done()
	ctx := context.Background()
	scopes := map[string]Scope{"all": AllScope}
	if tenant != "" {
		scopes["tenant"] = TenantScope(tenant)
	}
	for _, sn := range []string{"all", "tenant"} {
		sc, ok := scopes[sn]
		if !ok {
			continue
		}
		f := CombinedFilter{Park: true}
		f.scope = sc
		f.setPark(st)
		run := func(label string, pg FunnelPages) {
			var fn Funnel
			med, p95 := perfMeasure(t, 20, func() (err error) {
				fn, err = st.funnelWith(ctx, sc, f, nil, false, false, pg)
				return err
			})
			t.Logf("PERF %-6s %-34s updates=%d images=%d median=%d p95=%d ms", sn, label, fn.UpdateCount, fn.ImageCount, med.Milliseconds(), p95.Milliseconds())
		}
		run("default (cut)", FunnelPages{})
		for _, sk := range []string{"urgent", "host", "package", "installed", "fixed", "cves", "worst"} {
			for _, desc := range []bool{false, true} {
				run("updates sort="+sk+" desc="+boolS(desc), FunnelPages{Updates: FunnelPage{Sort: sk, Desc: desc, Offset: 100, Limit: 25}})
			}
		}
		for _, sk := range []string{"urgent", "image", "containers", "cves", "findings", "worst"} {
			for _, desc := range []bool{false, true} {
				run("images sort="+sk+" desc="+boolS(desc), FunnelPages{Images: FunnelPage{Sort: sk, Desc: desc, Limit: 25}})
			}
		}
	}
}

func boolS(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// TestPerfCVEAffectedBoth times the table "Affected here" of the biggest CVE for every sort, both directions, all hosts and
// the biggest tenant.
func TestPerfCVEAffectedBoth(t *testing.T) {
	st, id, tenant, done := perfStore(t)
	defer done()
	scopes := map[string]Scope{"all": AllScope}
	if tenant != "" {
		scopes["tenant"] = TenantScope(tenant)
	}
	for _, sn := range []string{"all", "tenant"} {
		sc, ok := scopes[sn]
		if !ok {
			continue
		}
		bigTenant := id
		if sn == "tenant" {
			_ = st.q().QueryRowContext(context.Background(), `SELECT vuln_id FROM finding_groups WHERE `+hostScopeSQL("host", "?1")+` GROUP BY vuln_id ORDER BY COUNT(*) DESC LIMIT 1`, sc.json()).Scan(&bigTenant)
		}
		for _, sk := range []string{"", AffHost, AffLocation, AffPackage, AffInstalled, AffFixed, AffStatus, AffSeen} {
			for _, desc := range []bool{false, true} {
				for _, off := range []int{0, 1500} {
					var total int
					med, p95 := perfMeasure(t, 20, func() (err error) {
						_, total, err = st.CVEAffectedPage(context.Background(), sc, bigTenant, CVEAffectedSpec{Sort: sk, Desc: desc, Offset: off, Limit: 10})
						return err
					})
					t.Logf("PERF %-6s %s sort=%-9s desc=%s off=%-5d total=%d median=%d p95=%d ms", sn, bigTenant, sk, boolS(desc), off, total, med.Milliseconds(), p95.Milliseconds())
				}
			}
		}
	}
}

// TestPerfCVEHeader times the reads of the header of the CVE page for the biggest CVE: the 1000 most urgent rows (the read of the page
// before), a short read, and the CVE row of the CVE view.
func TestPerfCVEHeader(t *testing.T) {
	st, id, tenant, done := perfStore(t)
	defer done()
	ctx := context.Background()
	for _, sn := range []string{"all", "tenant"} {
		sc := AllScope
		if sn == "tenant" {
			if tenant == "" {
				continue
			}
			sc = TenantScope(tenant)
		}
		for _, n := range []int{1000, 20} {
			med, p95 := perfMeasure(t, 10, func() error {
				_, err := st.ListCombinedScoped(ctx, sc, CombinedFilter{CVE: id}, n)
				return err
			})
			t.Logf("PERF %-6s header rows=%d median=%d p95=%d ms", sn, n, med.Milliseconds(), p95.Milliseconds())
		}
		med, p95 := perfMeasure(t, 10, func() error {
			_, err := st.ListCVEPage(ctx, sc, CombinedFilter{CVE: id}, CVESpec{Limit: 1})
			return err
		})
		t.Logf("PERF %-6s header cve view median=%d p95=%d ms", sn, med.Milliseconds(), p95.Milliseconds())
		med, p95 = perfMeasure(t, 20, func() error {
			_, err := st.CVEHeadScoped(ctx, sc, id)
			return err
		})
		t.Logf("PERF %-6s header CVEHeadScoped median=%d p95=%d ms", sn, med.Milliseconds(), p95.Milliseconds())
	}
}

// TestPerfKEVTab times the read of the KEV tab of /fix (PW_PERF_SCALE_DB, a private copy): the first 2000 CVEs in the "why now" order.
func TestPerfKEVTab(t *testing.T) {
	st, _, tenant, done := perfStore(t)
	defer done()
	ctx := context.Background()
	for _, sn := range []string{"all", "tenant"} {
		sc := AllScope
		if sn == "tenant" {
			if tenant == "" {
				continue
			}
			sc = TenantScope(tenant)
		}
		var gl CVEGroupList
		n := 0
		med, p95 := perfMeasure(t, 10, func() (err error) {
			gl, err = st.ListCVEPage(ctx, sc, CombinedFilter{Park: true}, CVESpec{Sort: "whynow", Limit: 2000})
			n = 0
			for _, g := range gl.Groups {
				if g.KEV {
					n++
				}
			}
			return err
		})
		t.Logf("PERF %-6s kev tab read kev=%d groups=%d median=%d p95=%d ms", sn, n, len(gl.Groups), med.Milliseconds(), p95.Milliseconds())
		for _, sk := range []string{"whynow", "id", "severity", "hosts", "pkgs", "fix", "epss"} {
			for _, desc := range []bool{false, true} {
				var total int
				med, p95 := perfMeasure(t, 20, func() (err error) {
					gl, err = st.ListCVEPage(ctx, sc, CombinedFilter{Park: true}, CVESpec{Sort: sk, Desc: desc, Offset: 25, Limit: 25, KEVOnly: true, Lean: true})
					total = gl.CVEs
					return err
				})
				t.Logf("PERF %-6s kev tab paged sort=%-8s desc=%s total=%d median=%d p95=%d ms", sn, sk, boolS(desc), total, med.Milliseconds(), p95.Milliseconds())
			}
		}
	}
}
