package store

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestPerfVulnsMatrix times ListCVEPage on a generated fleet (PW_PERF_SCALE_DB, a private copy) for every sort key
// and direction, a later page, and the filters host, search text, severity, fix and priority, for all hosts and
// the largest tenant (PW_PERF_TENANTS=1 gives the hosts of the copy two tenants). Each case runs 5 times: the table
// shows the first run and the median. It uses a read pool like the app.
func TestPerfVulnsMatrix(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetParkDays(30)
	var last string
	if err := w.db.QueryRow(`SELECT COALESCE(MAX(updated_at),'') FROM hosts`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if ts, err := time.Parse(time.RFC3339, last); err == nil {
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	ctx := context.Background()
	if os.Getenv("PW_PERF_TENANTS") != "" {
		if _, err := w.db.Exec(`UPDATE hosts SET tenant_id=CASE WHEN rowid%3=0 THEN 'b' ELSE 'a' END`); err != nil {
			t.Fatal(err)
		}
		tx, err := w.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.rebuildVulnSummary(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	scopes := map[string]Scope{"all": AllScope}
	var tenant, host string
	_ = w.db.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE tenant_id<>'' GROUP BY tenant_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&tenant)
	if tenant != "" {
		scopes["tenant:"+tenant] = TenantScope(tenant)
	}
	_ = w.db.QueryRowContext(ctx, `SELECT host FROM findings GROUP BY host ORDER BY COUNT(*) DESC LIMIT 1 OFFSET 20`).Scan(&host)
	type variant struct {
		name string
		f    CombinedFilter
		sp   CVESpec
	}
	base := CombinedFilter{Park: true}
	var vs []variant
	for _, sk := range []string{"", "id", "priority", "severity", "hosts", "findings", "kev", "epss", "whynow", "fix", "pkgs", "vendor"} {
		for _, desc := range []bool{false, true} {
			vs = append(vs, variant{fmt.Sprintf("sort=%s desc=%v", sk, desc), base, CVESpec{Sort: sk, Desc: desc, Limit: 25}})
		}
	}
	vs = append(vs, variant{"hosts page 40", base, CVESpec{Sort: "hosts", Limit: 25, Offset: 1000}})
	vs = append(vs, variant{"per=100", base, CVESpec{Limit: 100}})
	for _, sk := range []string{"", "id", "hosts", "pkgs", "vendor"} {
		for _, flt := range []struct {
			n string
			f CombinedFilter
		}{
			{"host", CombinedFilter{Park: true, FindingFilter: FindingFilter{Host: host}}},
			{"q=ssl", CombinedFilter{Park: true, FindingFilter: FindingFilter{Query: "ssl"}}},
			{"sev=HIGH", CombinedFilter{Park: true, FindingFilter: FindingFilter{Severity: "HIGH"}}},
			{"fix=available", CombinedFilter{Park: true, Fix: FixAvailable}},
			{"fix=none", CombinedFilter{Park: true, Fix: FixNone}},
			{"prio=now", CombinedFilter{Park: true, Priority: Tiers[0]}},
		} {
			vs = append(vs, variant{fmt.Sprintf("%s sort=%s", flt.n, sk), flt.f, CVESpec{Sort: sk, Limit: 25}})
		}
	}
	names := make([]string, 0, len(scopes))
	for k := range scopes {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, sn := range names {
		for _, v := range vs {
			if only := os.Getenv("PW_PERF_ONLY"); only != "" && !strings.Contains(sn+" "+v.name, only) {
				continue
			}
			var ds []time.Duration
			var total int
			for i := 0; i < 5; i++ {
				t0 := time.Now()
				gl, err := st.ListCVEPage(ctx, scopes[sn], v.f, v.sp)
				if err != nil {
					t.Fatalf("%s %s: %v", sn, v.name, err)
				}
				ds = append(ds, time.Since(t0))
				total = gl.CVEs
			}
			first := ds[0]
			slices.Sort(ds)
			t.Logf("PERF %-12s %-26s total=%-6d first=%-5d median=%d ms", sn, v.name, total, first.Milliseconds(), ds[2].Milliseconds())
		}
	}
}
