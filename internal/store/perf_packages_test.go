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

// TestPerfPackagesMatrix times PackageInventoryScoped on a generated fleet (PW_PERF_SCALE_DB) for every
// sort column and direction, every page size the UI offers, the kind filter, a name search, a second page
// and a tenant scope (the largest tenant, when the fleet has tenants). It uses a read pool like the app.
// Each variant runs 3 times; the table shows the first (cold) and the median run.
func TestPerfPackagesMatrix(t *testing.T) {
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
	if ts, err := time.Parse(time.RFC3339, last); err == nil { // the lists of a stored fixture age into stale: pin the clock to its data
		w.SetClock(func() time.Time { return ts.Add(time.Minute) })
	}
	realign := func() { // a refresh under the pinned clock, as a real one does: the host sets of package_stats match
		tx, err := w.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := w.refreshPackageStats(context.Background(), tx); err != nil {
			t.Fatal(err)
		}
		if err := w.refreshPackageVuln(context.Background(), tx); err != nil {
			t.Fatal(err)
		}
		if err := w.refreshPackageScopeStats(context.Background(), tx, nil); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("PW_PERF_TENANTS") != "" { // PW_PERF_SCALE_DB must be a private copy: this changes it
		if _, err := w.db.Exec(`UPDATE hosts SET tenant_id=CASE WHEN rowid%3=0 THEN 'b' ELSE 'a' END `); err != nil {
			t.Fatal(err)
		}
	}
	realign()
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetClock(w.now)
	ctx := context.Background()
	scopes := map[string]Scope{"all": AllScope}
	var tenant string
	_ = w.db.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE tenant_id<>'' GROUP BY tenant_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&tenant)
	if tenant != "" {
		scopes["tenant:"+tenant] = TenantScope(tenant)
		var other string
		_ = w.db.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE tenant_id<>'' AND tenant_id<>? GROUP BY tenant_id ORDER BY COUNT(*) DESC LIMIT 1`, tenant).Scan(&other)
		if other != "" { // a viewer of two tenants: the writer records the set and counts its rows
			scopes["tenants:"+tenant+"+"+other] = Scope{Tenants: []string{tenant, other}}
			if err := w.EnsurePackageCombo(ctx, []string{tenant, other}); err != nil {
				t.Fatal(err)
			}
		}
	}
	kind := ""
	_ = w.db.QueryRowContext(ctx, `SELECT ecosystem FROM lang_packages GROUP BY ecosystem ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&kind)
	type variant struct {
		name string
		f    PackageFilter
	}
	var vs []variant
	for _, sk := range []string{"", "name", "kind", "versions", "hosts", "cves", "worst"} {
		for _, desc := range []bool{false, true} {
			vs = append(vs, variant{fmt.Sprintf("sort=%s desc=%v per=25", sk, desc), PackageFilter{Sort: sk, Desc: desc, Limit: 25}})
		}
	}
	for _, per := range []int{5, 10, 50, 100, 250, 500} {
		vs = append(vs, variant{fmt.Sprintf("default per=%d", per), PackageFilter{Sort: "worst", Limit: per}})
		vs = append(vs, variant{fmt.Sprintf("cves desc per=%d", per), PackageFilter{Sort: "cves", Desc: true, Limit: per}})
	}
	vs = append(vs,
		variant{"worst per=25 page 40", PackageFilter{Sort: "worst", Limit: 25, Offset: 1000}},
		variant{"hosts desc per=500 page 3", PackageFilter{Sort: "hosts", Desc: true, Limit: 500, Offset: 1000}},
		variant{"search lib", PackageFilter{Query: "lib", Sort: "worst", Limit: 25}},
		variant{"search ssl cves", PackageFilter{Query: "ssl", Sort: "cves", Desc: true, Limit: 25}},
		variant{"search a (1 char)", PackageFilter{Query: "a", Sort: "worst", Limit: 25}},
	)
	if kind != "" {
		vs = append(vs,
			variant{"kind=" + kind + " worst", PackageFilter{Kind: kind, Sort: "worst", Limit: 25}},
			variant{"kind=" + kind + " name", PackageFilter{Kind: kind, Sort: "name", Limit: 25}},
			variant{"kind=dpkg worst", PackageFilter{Kind: PackageKindDpkg, Sort: "worst", Limit: 25}},
		)
	}
	names := make([]string, 0, len(scopes))
	for k := range scopes {
		names = append(names, k)
	}
	slices.Sort(names)
	var slow []string
	modes := []string{"before", "after"}
	if m := os.Getenv("PW_PERF_MODE"); m != "" { // only "before" or only "after"
		modes = []string{m}
	}
	only := strings.Split(os.Getenv("PW_PERF_ONLY"), ",") // keep the variants whose name or scope contains one of these texts
	for _, mode := range modes {                          // before: the grouped scan for a tenant; after: the stored tenant rows
		usePackageScopeStats = mode == "after" // before: the grouped scan over the packages of the tenant
		for _, sn := range names {
			usePackageVulnStore = mode == "after" || !strings.HasPrefix(sn, "tenants:") // before, a set of tenants counted from the findings
			for _, v := range vs {
				if os.Getenv("PW_PERF_ONLY") != "" && !slices.ContainsFunc(only, func(o string) bool { return strings.Contains(sn+" "+v.name, o) }) {
					continue
				}
				var ds []time.Duration
				var total int
				for i := 0; i < 3; i++ {
					t0 := time.Now()
					inv, err := st.PackageInventoryScoped(ctx, scopes[sn], v.f)
					if err != nil {
						t.Fatalf("%s %s: %v", sn, v.name, err)
					}
					ds = append(ds, time.Since(t0))
					total = inv.Total
				}
				first := ds[0]
				slices.Sort(ds)
				line := fmt.Sprintf("%-6s %-14s %-34s total=%-7d first=%-8s median=%s", mode, sn, v.name, total, first.Round(time.Millisecond), ds[1].Round(time.Millisecond))
				t.Log(line)
				if first > time.Second || ds[1] > time.Second {
					slow = append(slow, strings.TrimSpace(line))
				}
			}
		}
	}
	usePackageScopeStats, usePackageVulnStore = true, true
	if len(slow) > 0 {
		t.Logf("VARIANTS ABOVE 1 s: %d", len(slow))
	}
}
