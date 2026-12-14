package web

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// The kernel CVEs of a system container are not in the Open CVEs of /packages: they are counted apart
// and labelled "in the host kernel" (the running kernel is the one of the host of the container).
func TestPackagesCountHostKernelApart(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	k := inventory.Package{Name: "linux-image-6.8.0-1-generic", Version: "6.8.0-1.1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.8.0-1.1"}
	err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "vm1", ZabbixID: "1", PackagesAt: time.Now(), VirtContainer: "none", Packages: []inventory.Package{k}},
		{Name: "ct1", ZabbixID: "2", PackagesAt: time.Now(), VirtContainer: "lxc", Packages: []inventory.Package{k}},
		{Name: "ct2", ZabbixID: "3", PackagesAt: time.Now(), VirtContainer: "lxc", Packages: []inventory.Package{k}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"vm1", "ct1", "ct2"} {
		f := store.Finding{Pkg: k.Name, Installed: k.Version, VulnID: "CVE-2026-K1", Severity: "HIGH", Status: "fixed", FixedVersion: "6.8.0-2.2", SourceName: "linux", SourceVersion: k.Version}
		if h != "vm1" {
			f2 := f
			f2.VulnID = "CVE-2026-K2"
			if err := e.st.SaveScan(ctx, h, "h", "d", []store.Finding{f, f2}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := e.st.SaveScan(ctx, h, "h", "d", []store.Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	body := do(e, "GET", "/packages", viewer, nil).Body.String()
	i := strings.Index(body, ">"+k.Name+"</a>")
	if i < 0 {
		t.Fatal("kernel package not listed")
	}
	row := body[i : i+strings.Index(body[i:], "</tr>")]
	if !regexp.MustCompile(`title="Open CVEs of this package: list on /vulns">1</a>`).MatchString(row) {
		t.Errorf("Open CVEs must count the VM only (1): %s", row)
	}
	if !strings.Contains(row, "+ 2 in the host kernel") {
		t.Errorf("the CVEs of the system containers are not counted apart: %s", row)
	}
}
