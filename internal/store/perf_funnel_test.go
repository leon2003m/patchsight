package store

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
)

// TestPerfFunnelPages times the two tables of /fix (PW_PERF_SCALE_DB, a private copy) for every sort key, a first and a
// deep page, for all hosts and the largest tenant. "default" is the list cut at FunnelListMax (the old read).
func TestPerfFunnelPages(t *testing.T) {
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
	var last, tenant string
	_ = w.db.QueryRow(`SELECT COALESCE(MAX(updated_at),'') FROM hosts`).Scan(&last)
	if ts, err := time.Parse(time.RFC3339, last); err == nil {
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	_ = w.db.QueryRow(`SELECT tenant_id FROM hosts WHERE tenant_id<>'' GROUP BY tenant_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&tenant)
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	ctx := context.Background()
	scopes := map[string]Scope{"all": AllScope}
	if tenant != "" {
		scopes["tenant"] = TenantScope(tenant)
	}
	for sn, sc := range scopes {
		time1 := func(label string, spec CVESpec) {
			var ds []time.Duration
			var gl CVEGroupList
			for i := 0; i < 5; i++ {
				t0 := time.Now()
				var err error
				if gl, err = st.ListCVEPage(ctx, sc, CombinedFilter{Park: true}, spec); err != nil {
					t.Fatal(err)
				}
				ds = append(ds, time.Since(t0))
			}
			slices.Sort(ds)
			t.Logf("PERF %-6s %-28s updates=%d images=%d median=%d ms", sn, label, gl.Funnel.UpdateCount, gl.Funnel.ImageCount, ds[2].Milliseconds())
		}
		time1("default (cut)", CVESpec{Limit: 1})
		for _, sk := range []string{"urgent", "host", "package", "installed", "fixed", "cves", "worst"} {
			for _, off := range []int{0, 20000} {
				time1("updates sort="+sk+" off="+itoa(off), CVESpec{Limit: 1, Funnel: FunnelPages{Updates: FunnelPage{Sort: sk, Desc: true, Offset: off, Limit: 25}}})
			}
		}
		for _, sk := range []string{"urgent", "image", "containers", "cves", "findings", "worst"} {
			time1("images sort="+sk, CVESpec{Limit: 1, Funnel: FunnelPages{Images: FunnelPage{Sort: sk, Limit: 25}}})
		}
	}
}
