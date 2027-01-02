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

// TestPerfListsMatrix times the paged lists of docs/SCALE.md section 35 on a generated fleet (PW_PERF_SCALE_DB,
// a private copy). PW_PERF_MODE=old switches the new paths off (and drops the new indexes), "new" (default)
// runs them. PW_PERF_LISTS is a comma separated list of the groups to run (findings, image, host, containers).
// Each case runs 5 times; the table shows the median and the slowest run in ms.
func TestPerfListsMatrix(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	mode := os.Getenv("PW_PERF_MODE")
	only := os.Getenv("PW_PERF_LISTS")
	want := func(g string) bool { return only == "" || slices.Contains(strings.Split(only, ","), g) }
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
	if err := w.RefreshRollups(ctx); err != nil { // as the periodic sweep of the app does
		t.Fatal(err)
	}
	if os.Getenv("PW_PERF_TENANTS") != "" {
		if _, err := w.db.Exec(`UPDATE hosts SET tenant_id=CASE WHEN rowid%3=0 THEN 'b' WHEN rowid%7=0 THEN NULL ELSE 'a' END`); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "old" {
		useImageDetailSQL, useFindingsListSQL, useHostListWindow, useHostsPageSQL, useDigestActStore, useContainerRepoSQL, useContainerCountsStored = false, false, false, false, false, false, false
		_, _ = w.db.Exec(`DROP INDEX IF EXISTS finding_groups_list`)
	}
	st, err := OpenReadPool(w, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t.Logf("mode=%s", mode)
	run := func(name string, f func() error) {
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		t.Logf("| %-52s | %6.0f | %6.0f |", name, float64(ds[2].Microseconds())/1000, float64(ds[4].Microseconds())/1000)
	}
	scopes := []struct {
		name string
		sc   Scope
	}{{"all", AllScope}}
	if os.Getenv("PW_PERF_TENANTS") != "" {
		scopes = append(scopes, struct {
			name string
			sc   Scope
		}{"tenant a", TenantScope("a")}, struct {
			name string
			sc   Scope
		}{"tenants a+b", TenantScope("a", "b")})
	}
	big := "host0000.example.org"
	if want("findings") {
		for _, sc := range scopes {
			for _, sev := range []string{"", "CRITICAL", "LOW"} {
				run(fmt.Sprintf("list_vulns no host %s sev=%q first 50", sc.name, sev), func() error {
					_, _, err := st.ListFindingsPageScoped(ctx, sc.sc, "", sev, 50)
					return err
				})
			}
			run(fmt.Sprintf("list_vulns no host %s page 100..150 (offset)", sc.name), func() error {
				_, _, err := st.ListFindingsPageScoped(ctx, sc.sc, "", "", 150)
				return err
			})
			run(fmt.Sprintf("list_vulns host %s first 50", sc.name), func() error {
				_, _, err := st.ListFindingsPageScoped(ctx, sc.sc, big, "", 50)
				return err
			})
			var cur *FindingCursor
			fs, _, _ := st.ListFindingsAfterScoped(ctx, sc.sc, "", "", nil, 20000)
			if len(fs) > 0 {
				c := CursorOf(fs[len(fs)-1])
				cur = &c
			}
			run(fmt.Sprintf("list_vulns no host %s cursor deep (20000)", sc.name), func() error {
				_, _, err := st.ListFindingsAfterScoped(ctx, sc.sc, "", "", cur, 50)
				return err
			})
		}
	}
	if want("hosts") {
		for _, sc := range scopes {
			run(fmt.Sprintf("list_hosts %s page 1 (50)", sc.name), func() error {
				_, _, err := st.ListHostsPageScoped(ctx, sc.sc, 0, 50)
				return err
			})
			run(fmt.Sprintf("list_hosts %s page 5 (50)", sc.name), func() error {
				_, _, err := st.ListHostsPageScoped(ctx, sc.sc, 200, 50)
				return err
			})
			for _, key := range append([]string{HostSortWorst, HostSortHost, HostSortIP, HostSortType, HostSortOS, HostSortPackages, HostSortContainers}, HostSortKeyed...) {
				for _, desc := range []bool{false, true} {
					run(fmt.Sprintf("/hosts order %s sort=%s desc=%v (SQL page of 50)", sc.name, key, desc), func() error {
						_, _, _, err := st.HostsOrderPage(ctx, sc.sc, HostOrder{Sort: key, Desc: desc, Limit: 50, Offset: 50})
						return err
					})
				}
			}
			run(fmt.Sprintf("/hosts page data %s (all hosts + charts)", sc.name), func() error {
				_, err := st.HostsPageScoped(ctx, sc.sc)
				return err
			})
		}
	}
	if want("containers") {
		for _, sc := range scopes {
			for _, key := range []string{"name", "digest", "hosts", "containers", "scan", "scanned", "findings", "actnow", "digests"} {
				for _, desc := range []bool{false, true} {
					run(fmt.Sprintf("/containers %s sort=%s desc=%v", sc.name, key, desc), func() error {
						_, err := st.ContainerInventoryScoped(ctx, sc.sc, ContainerFilter{Sort: key, Desc: desc, Limit: 50})
						return err
					})
				}
			}
		}
	}
	if want("image") {
		var dgs []string
		rows, err := w.db.Query(`SELECT digest FROM image_findings GROUP BY digest ORDER BY COUNT(*) DESC LIMIT 1`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var d string
			_ = rows.Scan(&d)
			dgs = append(dgs, d)
		}
		_ = rows.Close()
		rows, _ = w.db.Query(`SELECT digest FROM image_findings GROUP BY digest ORDER BY COUNT(*) LIMIT 1 OFFSET 600`)
		for rows.Next() {
			var d string
			_ = rows.Scan(&d)
			dgs = append(dgs, d)
		}
		_ = rows.Close()
		for i, d := range dgs {
			for _, key := range []string{"sev", "cve", "pkg", "fixed", "act"} {
				for _, desc := range []bool{false, true} {
					run(fmt.Sprintf("image %s sort=%s desc=%v", []string{"big", "median"}[i], key, desc), func() error {
						_, err := st.ImageDetailScoped(ctx, AllScope, d, key, desc, 0, 50)
						return err
					})
				}
			}
		}
	}
	if want("host") {
		for _, h := range []string{big, "host0010.example.org"} {
			for _, key := range []string{"", HostFindSortSeverity, HostFindSortID, HostFindSortPackage, HostFindSortFirst} {
				run(fmt.Sprintf("host vulns %s sort=%q page 1", h[:8], key), func() error {
					_, err := st.HostFindingsPageScoped(ctx, AllScope, h, HostFindFilter{Sort: key}, 0, 50)
					return err
				})
			}
			run(fmt.Sprintf("host vulns %s page 5 (offset 200)", h[:8]), func() error {
				_, err := st.HostFindingsPageScoped(ctx, AllScope, h, HostFindFilter{}, 200, 50)
				return err
			})
			for _, key := range []string{"", SoftSortName, SoftSortCVEs, SoftSortUpdate, SoftSortVersion} {
				run(fmt.Sprintf("host software %s sort=%q", h[:8], key), func() error {
					_, err := st.HostSoftwarePageScoped(ctx, AllScope, h, HostSoftwareFilter{Sort: key}, 0, 50)
					return err
				})
			}
		}
	}
}
