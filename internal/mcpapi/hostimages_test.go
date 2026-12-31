package mcpapi

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// list_hosts: a patched host whose fixable findings are all in its images shows
// vuln_no_fix == vuln_total (OS packages only) and image_vuln_fixable > 0.
func TestListHostsImageCounts(t *testing.T) {
	ctx := context.Background()
	ctr := func(name string) inventory.Container {
		return inventory.Container{Name: name, ImageRef: "reg.example/app:1", ImageDigest: fxDigest, State: "running", ScanRef: "reg.example/app@" + fxDigest}
	}
	f := newFixture(t, nil)
	snap := store.HostSnapshot{Name: "img-host", ZabbixID: "900", TenantID: "a", IPs: []string{"10.50.0.1"}, VirtContainer: "none", VirtMachine: "kvm", ContainersKnown: true,
		Containers: []inventory.Container{ctr("c1"), ctr("c2")}, Packages: []inventory.Package{fxPkg("nofix", "1", "nofix")}}
	if err := f.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SaveScan(ctx, "img-host", "h", "db", []store.Finding{{Pkg: "nofix", Installed: "1", VulnID: "CVE-2026-7001", Severity: "HIGH", Status: "affected", SourceName: "nofix", SourceVersion: "1"}}); err != nil {
		t.Fatal(err)
	}
	img := []store.Finding{
		{Pkg: "libx", Installed: "1", VulnID: "CVE-2026-7101", Severity: "CRITICAL", FixedVersion: "3", Status: "fixed"},
		{Pkg: "liby", Installed: "1", VulnID: "CVE-2026-7102", Severity: "HIGH", FixedVersion: "2", Status: "fixed"},
		{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-7103", Severity: "HIGH", Status: "affected"},
		{Pkg: "liba", Installed: "1", VulnID: "CVE-2026-7104", Severity: "LOW", FixedVersion: "2", Status: "fixed"}, // assessed below
	}
	if err := f.st.SaveImageScan(ctx, fxDigest, "reg.example/app@"+fxDigest, "db", 0, img); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AssessScoped(ctx, store.AllScope, "x", store.AssessInput{Host: "img-host", VulnID: "CVE-2026-7104", Image: "reg.example/app", State: store.AssessNotAffected,
		Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	var hs ListHostsOut
	f.call(t, uAll, "list_hosts", map[string]any{}, &hs)
	var got *HostItem
	for i := range hs.Hosts {
		if hs.Hosts[i].Name == "img-host" {
			got = &hs.Hosts[i]
		}
	}
	if got == nil {
		t.Fatalf("img-host missing: %+v", hs)
	}
	if got.VulnTotal != 1 || got.VulnNoFix != got.VulnTotal {
		t.Errorf("package counts: total %d no_fix %d, want 1 and 1", got.VulnTotal, got.VulnNoFix)
	}
	// 2 containers x 4 findings, minus the assessed one in each: 6; fixable 2 x 2 = 4.
	if got.ImageVulnTotal != 6 || got.ImageVulnCritical != 2 || got.ImageVulnHigh != 4 || got.ImageVulnFixable != 4 {
		t.Errorf("image counts: %+v", got)
	}
}

// list_hosts: an unknown or partial update list is null, never a number.
func TestListHostsUnknownUpdatesAreNull(t *testing.T) {
	up := []inventory.Upgradable{{Name: "bash", Current: "1", Candidate: "2"}}
	f := newFixture(t, nil)
	now := time.Now()
	if err := f.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "partial-host", ZabbixID: "901", TenantID: "a", PackagesAt: now, Upgradable: up, Truncated: []string{"patchsight.apt.upgradable"}},
		{Name: "stale-host", ZabbixID: "902", TenantID: "a", PackagesAt: now, Stale: []string{"patchsight.apt.upgradable"}},
		{Name: "current-host", ZabbixID: "903", TenantID: "a", PackagesAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	var hs ListHostsOut
	f.call(t, uAll, "list_hosts", map[string]any{}, &hs)
	got := map[string]*int{}
	for _, h := range hs.Hosts {
		got[h.Name] = h.Upgradable
	}
	for _, name := range []string{"partial-host", "stale-host"} {
		if n, ok := got[name]; !ok || n != nil {
			t.Errorf("%s: present %v, upgradable %v, want null", name, ok, n)
		}
	}
	if n := got["current-host"]; n == nil || *n != 0 {
		t.Errorf("current-host: %v, want 0", n)
	}
}
