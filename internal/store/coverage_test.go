package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestCoverageStates(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a-all", ZabbixID: "1", PackagesAt: s.now(),
			Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "glpi-agent", Version: "1.21-1", Origin: "dpkg-status"}}},
			Files:  &inventory.Result[string]{Items: []string{"/opt/x", "/usr/local/bin/y"}},
			Procs:  &inventory.Result[string]{Items: []string{"/usr/local/bin/y"}}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}},
		{Name: "b-clean", ZabbixID: "2", PackagesAt: s.now(),
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()}},
		{Name: "c-nodistro", ZabbixID: "3", PackagesAt: s.now(),
			Origin: &inventory.Origins{}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}},
		{Name: "d-missing", ZabbixID: "4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 4 {
		t.Fatalf("%+v %v", hs, err)
	}
	a, b, c, d := hs[0], hs[1], hs[2], hs[3]
	if a.NotCovered() != 4 || a.CoverageUnknown() || a.OutOfDistro != 1 || a.UnmanagedFiles != 2 || a.UnmanagedProcs != 1 {
		t.Errorf("a: %+v", a.Coverage)
	}
	// empty lists on every source = none found, not unknown
	if b.NotCovered() != 0 || b.CoverageUnknown() {
		t.Errorf("b: %+v", b.Coverage)
	}
	// no distro source: origin is unknown (single host-level status)
	if c.OriginState != StateNoDistro || !c.CoverageUnknown() {
		t.Errorf("c: %+v", c.Coverage)
	}
	// nothing delivered: unknown, never zero-and-clean
	if d.OriginState != StateUnknown || d.FilesState != StateUnknown || d.ProcsState != StateUnknown || !d.CoverageUnknown() {
		t.Errorf("d: %+v", d.Coverage)
	}
	det, ok, err := s.GetHost(ctx, "a-all")
	if err != nil || !ok || len(det.OutOfDistroList) != 1 || det.OutOfDistroList[0].Origin != "dpkg-status" ||
		len(det.UnmanagedFileList) != 2 || len(det.UnmanagedProcList) != 1 {
		t.Fatalf("%+v %v %v", det, ok, err)
	}
	// a new snapshot replaces the coverage data too
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a-all", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	det, _, _ = s.GetHost(ctx, "a-all")
	if len(det.OutOfDistroList)+len(det.UnmanagedFileList)+len(det.UnmanagedProcList) != 0 || det.OriginState != StateUnknown {
		t.Errorf("stale coverage: %+v", det)
	}
}

// Every detected PHP application (composer root package) counts once as not
// covered, with or without a version and with or without findings; bundled
// libraries do not count. With the lang inventory unknown nothing is counted.
func TestCoverageComposerApps(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	const php, js = "/vendor/composer/installed.php", "/vendor/composer/installed.json"
	lang := &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
		{Ecosystem: "composer", Name: "acme/shop", Version: "unknown", Path: "/var/www/shop" + php, Count: 1},
		{Ecosystem: "composer", Name: "glpi/glpi", Version: "10.0.10", Path: "/var/www/glpi" + php, Count: 1},
		{Ecosystem: "composer", Name: "twig/twig", Version: "3.7.0", Path: "/var/www/glpi" + js, Count: 1},
		// same name and version: root on one path, library on another
		{Ecosystem: "composer", Name: "acme/lib", Version: "1.0.0", Path: "/var/www/a" + php, Count: 1},
		{Ecosystem: "composer", Name: "acme/lib", Version: "1.0.0", Path: "/var/www/b" + js, Count: 2},
	}}
	base := func(name string, l *inventory.LangScan) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: name, PackagesAt: s.now(), Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{},
			Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: l}
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{base("a", lang), base("b", nil)}); err != nil {
		t.Fatal(err)
	}
	// findings for an application do not change the count
	if err := s.SaveScan(ctx, "a", "h", "db", []Finding{{Ecosystem: "composer", Pkg: "glpi/glpi", Installed: "10.0.10",
		VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "10.0.11", Status: "fixed"}}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 2 {
		t.Fatalf("%+v %v", hs, err)
	}
	if a := hs[0]; a.Apps != 3 || a.NotCovered() != 3 || a.CoverageUnknown() || a.VulnTotal != 1 {
		t.Errorf("a: %+v", a)
	}
	if b := hs[1]; b.LangState != StateUnknown || b.Apps != 0 || b.NotCovered() != 0 || !b.CoverageUnknown() {
		t.Errorf("b: %+v", b.Coverage)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || st[0].NotCovered() != hs[0].NotCovered() || st[0].Apps != hs[0].Apps || st[1].NotCovered() != 0 {
		t.Errorf("status disagrees with the host list: %+v %v", st, err)
	}
	pkgs, _, err := s.HostLangPackages(ctx, "a")
	if err != nil || len(pkgs) != 5 {
		t.Fatalf("both roles of acme/lib must be stored: %+v %v", pkgs, err)
	}
	apps := 0
	for _, p := range pkgs {
		if p.IsApp() {
			apps++
		}
	}
	if apps != 3 {
		t.Errorf("IsApp rows: %d", apps)
	}
}
