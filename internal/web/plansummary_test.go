package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// planActionEnv: web1 with a plain upgrade (curl), a kernel ABI package and an
// obsolete release package (libssl1.1, fixed only on another release line).
func planActionEnv(t *testing.T, virt string) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	pkgs := []inventory.Package{
		{Name: "curl", Version: "1", Arch: "amd64"},
		{Name: "linux-image-6.1.0-18-amd64", Version: "6.1.76-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.76-1"},
		{Name: "libssl1.1", Version: "1.1.1n-0+deb11u5", Arch: "amd64"},
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", VirtContainer: virt, Packages: pkgs,
		Upgradable: []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}}}}); err != nil {
		t.Fatal(err)
	}
	fs := []store.Finding{
		{Pkg: "curl", Installed: "1", FixedVersion: "2", VulnID: "CVE-2026-10", Severity: "LOW", Status: "fixed", Title: "curl"},
		{Pkg: "linux-image-6.1.0-18-amd64", Installed: "6.1.76-1", FixedVersion: "6.1.90-1", VulnID: "CVE-2026-11", Severity: "HIGH", Status: "fixed", Title: "kernel",
			SourceName: "linux", SourceVersion: "6.1.76-1"},
		{Pkg: "libssl1.1", Installed: "1.1.1n-0+deb11u5", FixedVersion: "3.0.11-1~deb12u2", VulnID: "CVE-2026-12", Severity: "HIGH", Status: "fixed", Title: "ssl"},
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestProposalPageKernelAndRemoveRows(t *testing.T) {
	t.Parallel()
	e := planActionEnv(t, "")
	body := do(e, "GET", "/proposals/1", viewer, nil).Body.String()
	for _, want := range []string{
		"linux-image-6.1.0-18-amd64", "new kernel (see below)", // kernel row: no target version
		"libssl1.1", "remove (obsolete)", // remove row
		"apt-get update &amp;&amp; apt-get install --only-upgrade curl", // only the plain upgrade in the command
		"apt-get remove --simulate libssl1.1",
		"Reboot required (kernel ABI package)",
		"Left over from an older release",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("proposal page lacks %q", want)
		}
	}
	if strings.Contains(body, "--only-upgrade curl linux-image") || strings.Contains(body, "--only-upgrade curl libssl1.1") {
		t.Error("kernel or obsolete package in the upgrade command")
	}
	if strings.Contains(body, "no effect in a container") {
		t.Error("container text on a normal host")
	}
}

func TestProposalListFixSummaryFollowsPlan(t *testing.T) {
	t.Parallel()
	e := planActionEnv(t, "")
	list := do(e, "GET", "/proposals", viewer, nil).Body.String()
	want := "upgrade 1 package: curl; kernel: upgrade metapackage &#43; reboot (1); remove 1 obsolete package: libssl1.1" // html/template escapes +
	if !strings.Contains(list, want) {
		t.Errorf("list lacks %q:\n%s", want, list)
	}
	e = planActionEnv(t, "docker") // an application container keeps the kernel packages as notes
	list = do(e, "GET", "/proposals", viewer, nil).Body.String()
	want = "upgrade 1 package: curl; remove 1 obsolete package: libssl1.1; 1 kernel package without effect (container)"
	if !strings.Contains(list, want) {
		t.Errorf("container list lacks %q:\n%s", want, list)
	}
	e = planActionEnv(t, "lxc") // a system container: the kernel is the host's, no kernel target at all
	list = do(e, "GET", "/proposals", viewer, nil).Body.String()
	want = "upgrade 1 package: curl; remove 1 obsolete package: libssl1.1"
	if !strings.Contains(list, want) || strings.Contains(list, "kernel") {
		t.Errorf("system container list: want %q and no kernel text:\n%s", want, list)
	}
}
