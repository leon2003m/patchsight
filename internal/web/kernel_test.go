package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func kernelWebEnv(t *testing.T, reboot *bool) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []store.Finding
	for _, b := range []struct{ abi, ver string }{{"85", "6.8.0-85.85"}, {"87", "6.8.0-87.88"}} {
		for _, n := range []string{"linux-image-6.8.0-" + b.abi + "-generic", "linux-headers-6.8.0-" + b.abi, "linux-modules-6.8.0-" + b.abi + "-generic"} {
			pkgs = append(pkgs, inventory.Package{Name: n, Version: b.ver, Arch: "amd64", SourceName: "linux", SourceVersion: b.ver})
			fs = append(fs, store.Finding{Pkg: n, Installed: b.ver, VulnID: "CVE-2026-1111", Severity: "HIGH", Status: "affected", Title: "kernel bug",
				SourceName: "linux", SourceVersion: b.ver, AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: store.ImpactPrivesc})
		}
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "u1", ZabbixID: "1", RebootRequired: reboot, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: pkgs}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "u1", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	return e
}

func TestKernelNotBootedPages(t *testing.T) {
	t.Parallel()
	no := false
	e := kernelWebEnv(t, &no)
	body := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	// 2 builds x 1 CVE = 2 groups, binaries listed under the row
	for _, want := range []string{"2 finding", "3 binary package(s)", "linux-headers-6.8.0-85", "old kernel, not booted: remove it (apt autoremove --purge)"} {
		if !strings.Contains(body, want) {
			t.Errorf("/vulns lacks %q", want)
		}
	}
	if n := strings.Count(body, "old kernel, not booted"); n != 1 {
		t.Errorf("%d rows marked, want 1", n)
	}
	// filter by binary name finds the group; kernel filter splits
	if b := do(e, "GET", "/vulns?view=findings&q=linux-modules-6.8.0-87", viewer, nil).Body.String(); !strings.Contains(b, "1 finding") || !strings.Contains(b, "linux-image-6.8.0-87-generic") {
		t.Errorf("binary search: %s", b)
	}
	if b := do(e, "GET", "/vulns?view=findings&kernel=inactive", viewer, nil).Body.String(); !strings.Contains(b, "1 finding") || !strings.Contains(b, "6.8.0-85.85") {
		t.Error("kernel=inactive wrong")
	}
	if b := do(e, "GET", "/vulns?view=findings&kernel=active", viewer, nil).Body.String(); !strings.Contains(b, "1 finding") || strings.Contains(b, "remove it") {
		t.Error("kernel=active wrong")
	}
	host := do(e, "GET", "/hosts/u1", viewer, nil).Body.String()
	for _, want := range []string{`linux 6.8.0-87.88</td><td data-label="State"><strong>running</strong></td><td class="num" data-label="CVEs">1</td><td class="num" data-label="Fixed in a newer build">0</td>`,
		`linux 6.8.0-85.85</td><td data-label="State"><span class="state-open">installed, not booted</span></td><td class="num" data-label="CVEs">1</td>`,
		"1 CVE(s) in kernel builds that are installed but not booted"} {
		if !strings.Contains(host, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	// the findings tab marks the inactive build (priority plan) and only that one
	if vb := do(e, "GET", "/hosts/u1/vulns", viewer, nil).Body.String(); strings.Count(vb, "old kernel, not booted") != 1 {
		t.Errorf("host findings tab: want one row marked as an old kernel:\n%s", vb)
	}
	// the host list shows the grouped count
	if b := do(e, "GET", "/hosts", viewer, nil).Body.String(); !strings.Contains(b, ">2</a>") {
		t.Errorf("host list count:\n%s", b)
	}
}

func TestKernelNothingMarkedWithPendingReboot(t *testing.T) {
	t.Parallel()
	yes := true
	for _, flag := range []*bool{&yes, nil} {
		e := kernelWebEnv(t, flag)
		if b := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String(); strings.Contains(b, "remove it") {
			t.Errorf("flag %v: something marked", flag)
		}
		host := do(e, "GET", "/hosts/u1", viewer, nil).Body.String()
		if !strings.Contains(host, `<td data-label="State">unknown</td><td class="num" data-label="CVEs">1</td>`) || strings.Contains(host, "installed but not booted") {
			t.Errorf("flag %v: host page", flag)
		}
		if vb := do(e, "GET", "/hosts/u1/vulns", viewer, nil).Body.String(); strings.Contains(vb, "old kernel, not booted") {
			t.Errorf("flag %v: findings tab marks a kernel", flag)
		}
	}
}
