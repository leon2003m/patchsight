package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestPackagesVulnColumnsAndSort(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	ctx := context.Background()
	h := HostSnapshot{Name: "host001.example.org", ZabbixID: "z1", PackagesAt: e.s.now(), Packages: []inventory.Package{
		{Name: "libfoo", Version: "1"}, {Name: "libbar", Version: "1"}, {Name: "libclean", Version: "1"}}}
	e.snap(h)
	low := watchFinding("CVE-2026-0301", "libbar", "2")
	low.Severity = "LOW"
	fs := []Finding{watchFinding("CVE-2026-0300", "libfoo", "2"), watchFinding("CVE-2026-0302", "libfoo", "2"), low}
	if err := e.s.SaveScan(ctx, h.Name, "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	// every sort works and carries the numbers
	for _, sort := range []string{"", "worst", "cves", "name", "hosts"} {
		inv, err := e.s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Sort: sort})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]PackageRow{}
		for _, r := range inv.Rows {
			got[r.Name] = r
		}
		if got["libfoo"].OpenCVEs != 2 || got["libfoo"].Worst != 0 || got["libbar"].OpenCVEs != 1 || got["libbar"].Worst != 3 ||
			got["libclean"].OpenCVEs != 0 || got["libclean"].Worst != PackageNoVuln {
			t.Fatalf("sort %q: %+v", sort, got)
		}
	}
	inv, _ := e.s.PackageInventoryScoped(ctx, AllScope, PackageFilter{})
	if inv.Rows[0].Name != "libfoo" || inv.Rows[len(inv.Rows)-1].Name != "libclean" {
		t.Fatalf("default order is worst severity first: %+v", inv.Rows)
	}
	inv, _ = e.s.PackageInventoryScoped(ctx, AllScope, PackageFilter{Sort: "cves", Desc: true})
	if inv.Rows[0].Name != "libfoo" {
		t.Fatalf("cves desc: %+v", inv.Rows)
	}
}

func TestSoftwareKernelBuildIsOneRow(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []Finding
	for _, n := range []string{"linux-headers-6.8.0-87", "linux-modules-6.8.0-87-generic", "linux-tools-6.8.0-87"} {
		pkgs = append(pkgs, inventory.Package{Name: n, Version: "6.8.0-87.88", SourceName: "linux", SourceVersion: "6.8.0-87.88"})
		f := watchFinding("CVE-2026-0400", n, "6.8.0-90.91")
		f.SourceName, f.SourceVersion, f.Installed = "linux", "6.8.0-87.88", "6.8.0-87.88"
		fs = append(fs, f)
	}
	pkgs = append(pkgs, inventory.Package{Name: "curl", Version: "1"})
	h := HostSnapshot{Name: "host002.example.org", ZabbixID: "z2", PackagesAt: e.s.now(), Packages: pkgs}
	e.snap(h)
	if err := e.s.SaveScan(ctx, h.Name, "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	pg, err := e.s.HostSoftwarePageScoped(ctx, AllScope, h.Name, HostSoftwareFilter{}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if pg.Total != 2 {
		t.Fatalf("rows %d, want 2 (one kernel build, curl): %+v", pg.Total, pg.Rows)
	}
	for _, r := range pg.Rows {
		if r.Name != "curl" && (r.Binaries != 3 || r.Open != 1 || r.BuildLabel() != "linux 6.8.0-87.88") {
			t.Fatalf("kernel row: %+v", r)
		}
	}
	// a search for one binary name finds the build row
	pg, err = e.s.HostSoftwarePageScoped(ctx, AllScope, h.Name, HostSoftwareFilter{Query: "linux-tools"}, 0, 50)
	if err != nil || pg.Total != 1 {
		t.Fatalf("search by binary name: %d %v", pg.Total, err)
	}
}
