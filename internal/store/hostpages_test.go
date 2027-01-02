package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// bigHost seeds two hosts: "big" with n packages, n findings, n/10 language packages and
// n/10 unmanaged files, and "other" with one finding that must never show on big's pages.
func bigHost(t *testing.T, s *Store, n int) {
	t.Helper()
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []Finding
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("pkg%05d", i)
		pkgs = append(pkgs, inventory.Package{Name: name, Version: "1", Arch: "amd64", SourceName: name, SourceVersion: "1"})
		fs = append(fs, Finding{Pkg: name, Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%05d", i), Severity: []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}[i%4], FixedVersion: []string{"", "2"}[i%2], Status: "affected", Title: "t",
			SourceName: name, SourceVersion: "1"})
	}
	var lang []inventory.LangPackage
	var files []string
	for i := 0; i < n/10; i++ {
		lang = append(lang, inventory.LangPackage{Ecosystem: "npm", Name: fmt.Sprintf("lib%d", i), Version: "1", Path: fmt.Sprintf("/srv/app/node_modules/lib%d", i), Count: 1})
		files = append(files, fmt.Sprintf("/opt/tool%d", i))
	}
	snaps := []HostSnapshot{
		{Name: "big", ZabbixID: "1", Packages: pkgs, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{Items: files}, Procs: &inventory.Result[string]{},
			Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: lang}},
		{Name: "other", ZabbixID: "2", Packages: []inventory.Package{{Name: "secretpkg", Version: "1", Arch: "amd64", SourceName: "secretpkg", SourceVersion: "1"}},
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{Items: files}, Procs: &inventory.Result[string]{},
			Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: lang}},
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "big", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "other", "h", "db", []Finding{{Pkg: "secretpkg", Installed: "1", VulnID: "CVE-2026-99999", Severity: "CRITICAL", Status: "affected", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
}

func TestHostFindingsPageInSQL(t *testing.T) {
	t.Parallel()
	s := open(t)
	bigHost(t, s, 3000)
	ctx := context.Background()
	all := AllScope
	pg, err := s.HostFindingsPageScoped(ctx, all, "big", HostFindFilter{}, 0, 25)
	if err != nil || pg.Total != 3000 || len(pg.Rows) != 25 {
		t.Fatalf("page: total %d rows %d err %v", pg.Total, len(pg.Rows), err)
	}
	last, err := s.HostFindingsPageScoped(ctx, all, "big", HostFindFilter{Sort: HostFindSortID, Desc: true}, 2975, 25)
	if err != nil || len(last.Rows) != 25 || last.Rows[24].VulnID != "CVE-2026-00000" {
		t.Fatalf("last page: %d %v", len(last.Rows), err)
	}
	fixed, _ := s.HostFindingsPageScoped(ctx, all, "big", HostFindFilter{Fix: FixAvailable, Severity: "HIGH"}, 0, 1)
	if fixed.Total != 750 {
		t.Errorf("high with a fix: %d, want 750", fixed.Total)
	}
	if q, _ := s.HostFindingsPageScoped(ctx, all, "big", HostFindFilter{Query: "pkg0012"}, 0, 100); q.Total != 10 {
		t.Errorf("search: %d", q.Total)
	}
	sum, err := s.HostFindingSummaryScoped(ctx, all, "big", nil, nil)
	if err != nil || sum.Open != 3000 || sum.Sev[0] != 750 || sum.FixAvail != 1500 || sum.FixNone != 1500 {
		t.Errorf("summary %+v %v", sum, err)
	}
	// another host's rows never show, and an invisible host is an error
	if o, _ := s.HostFindingsPageScoped(ctx, all, "other", HostFindFilter{}, 0, 100); o.Total != 1 || o.Rows[0].Pkg != "secretpkg" {
		t.Errorf("other host: %+v", o)
	}
	if _, err := s.HostFindingsPageScoped(ctx, TenantScope("nobody"), "big", HostFindFilter{}, 0, 25); err != ErrHostNotVisible {
		t.Errorf("tenant scope: %v, want ErrHostNotVisible", err)
	}
	tabs, err := s.HostTabsScoped(ctx, all, "big")
	if err != nil || tabs.Findings != 3000 || tabs.Software != 3000+300+300 {
		t.Errorf("tabs %+v %v", tabs, err)
	}
	sw, err := s.HostSoftwarePageScoped(ctx, all, "big", HostSoftwareFilter{Sort: SoftSortName, Desc: true}, 0, 25)
	if err != nil || sw.Total != 3600 || len(sw.Rows) != 25 {
		t.Fatalf("software: %d %d %v", sw.Total, len(sw.Rows), err)
	}
	if sw.Rows[0].Name != "pkg02999" {
		t.Errorf("software sort: %s", sw.Rows[0].Name)
	}
	for _, r := range sw.Rows {
		if r.Kind == "file" && r.Scanned {
			t.Error("an unmanaged file is scanned")
		}
	}
}

// The union queries read one host through its indexes: no scan of a whole table.
func TestHostPageQueryPlans(t *testing.T) {
	t.Parallel()
	s := open(t)
	bigHost(t, s, 500)
	ctx := context.Background()
	s.Optimize(ctx) // the statistics a real fleet has: a host is a small part of every table
	check := func(name, query string, args []any, tables ...string) {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer rows.Close()
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		for _, d := range plan {
			for _, tb := range tables {
				// "SCAN g" or "SCAN finding_groups": a full scan of a table of every host
				// (ct is the per-host table of scanned containers: its scan is meant)
				if (d == "SCAN "+tb || strings.HasPrefix(d, "SCAN "+tb+" ")) && !strings.Contains(d, "json_each") {
					t.Errorf("%s: full scan: %s\n%s", name, d, strings.Join(plan, "\n"))
				}
			}
		}
	}
	f := HostFindFilter{Severity: "HIGH", Query: "pkg", Sort: HostFindSortPackage}
	base, err := s.hostFindBase(ctx, "big", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	where, args := f.where(base)
	check("findings page", s.hostFindCTE()+` SELECT src, vuln FROM f`+where+f.order()+` LIMIT 25 OFFSET 0`, args, "g", "finding_groups", "c", "containers", "i", "image_findings", "packages")
	sf := HostSoftwareFilter{Origin: OriginUpgradable, Query: "x", Sort: SoftSortVersion}
	sbase, err := s.hostSoftArgs(ctx, AllScope, "big", nil)
	if err != nil {
		t.Fatal(err)
	}
	sargs := append(sf.filterArgs(sbase), sf.sortCode(), 25, 0)
	check("software page", hostSoftPageSQL, sargs, "p", "packages", "l", "lang_packages", "u", "unmanaged", "o", "out_of_distro", "findings")
}

// The version columns sort like dpkg orders versions, not as text.
func TestHostVersionSortIsVersionAware(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx, `SELECT v FROM (SELECT '1.9' AS v UNION ALL SELECT '1.10' UNION ALL SELECT '1:0.5' UNION ALL SELECT '1.0~rc1' UNION ALL SELECT '1.0' UNION ALL SELECT '1.0-1+deb12u2' UNION ALL SELECT '1.0-1+deb12u10') ORDER BY v COLLATE debver`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	if want := "1.0~rc1,1.0,1.0-1+deb12u2,1.0-1+deb12u10,1.9,1.10,1:0.5"; strings.Join(got, ",") != want {
		t.Errorf("order %v, want %s", got, want)
	}
	// and through the host software table
	snap := HostSnapshot{Name: "v", ZabbixID: "1", Packages: []inventory.Package{
		{Name: "a", Version: "1.10", Arch: "amd64", SourceName: "a", SourceVersion: "1.10"}, {Name: "b", Version: "1.9", Arch: "amd64", SourceName: "b", SourceVersion: "1.9"},
		{Name: "c", Version: "1:0.1", Arch: "amd64", SourceName: "c", SourceVersion: "1:0.1"}}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "v", HostSoftwareFilter{Sort: SoftSortVersion}, 0, 10)
	if err != nil || len(pg.Rows) != 3 || pg.Rows[0].Name != "b" || pg.Rows[1].Name != "a" || pg.Rows[2].Name != "c" {
		t.Errorf("software sort by version: %+v %v", pg.Rows, err)
	}
}
