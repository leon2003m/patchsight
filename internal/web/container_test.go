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

// containerWebEnv: a host with two kernel builds, curl, and findings for all; virt is what the host reported.
func containerWebEnv(t *testing.T, virt string) *env {
	t.Helper()
	e := setup(t, false)
	ctx := context.Background()
	var pkgs []inventory.Package
	var fs []store.Finding
	for _, n := range []string{"linux-image-6.8.0-87-generic", "linux-headers-6.8.0-87"} {
		pkgs = append(pkgs, inventory.Package{Name: n, Version: "6.8.0-87.88", Arch: "amd64", SourceName: "linux", SourceVersion: "6.8.0-87.88"})
		fs = append(fs, store.Finding{Pkg: n, Installed: "6.8.0-87.88", FixedVersion: "6.8.0-100.100", VulnID: "CVE-2026-1111", Severity: "CRITICAL", Status: "fixed", Title: "kernel bug",
			SourceName: "linux", SourceVersion: "6.8.0-87.88", AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: "code-exec"})
	}
	pkgs = append(pkgs, inventory.Package{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"})
	fs = append(fs, store.Finding{Pkg: "curl", Installed: "1", FixedVersion: "2", VulnID: "CVE-2026-2222", Severity: "LOW", Status: "fixed", Title: "curl bug",
		SourceName: "curl", SourceVersion: "1", AttackVector: "local", PrivRequired: "low", UserInteraction: "none", Impact: "dos"})
	no := false
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "u1", ZabbixID: "1", RebootRequired: &no, VirtContainer: virt,
		OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: pkgs, Upgradable: []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "u1", "h", "d", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "u1", ""); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	return e
}

// A system container's kernel findings are left out of every list and listed apart on the host page.
func TestSystemContainerHostPages(t *testing.T) {
	t.Parallel()
	e := containerWebEnv(t, "lxc")
	host := do(e, "GET", "/hosts/u1/vulns", viewer, nil).Body.String()
	for _, want := range []string{"In the host kernel", "CVE-2026-1111", "Patch the host that runs this container", "CVE-2026-2222"} {
		if !strings.Contains(host, want) {
			t.Errorf("host findings page lacks %q", want)
		}
	}
	if vulns := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String(); strings.Contains(vulns, "CVE-2026-1111") || !strings.Contains(vulns, "CVE-2026-2222") {
		t.Error("/vulns lists the host kernel finding or lacks the other one")
	}
	prop := do(e, "GET", "/proposals/1", viewer, nil).Body.String()
	if strings.Contains(prop, "linux-image-6.8.0-87-generic") || !strings.Contains(prop, "--only-upgrade curl") {
		t.Errorf("proposal page of a system container:\n%s", prop)
	}
}

func TestContainerHostPages(t *testing.T) {
	t.Parallel()
	e := containerWebEnv(t, "docker")
	host := do(e, "GET", "/hosts/u1", viewer, nil).Body.String()
	for _, want := range []string{"This host is a container (docker)", "no effect in a container; patch the host kernel", "container, no effect", "installed but without effect (container)"} {
		if !strings.Contains(host, want) {
			t.Errorf("host page lacks %q", want)
		}
	}
	vulns := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	if n := strings.Count(vulns, "no effect in a container: it runs the host&#39;s kernel; patch the host kernel"); n != 1 {
		t.Errorf("/vulns: %d marked rows, want 1 (the kernel group)\n%s", n, vulns)
	}
	if b := do(e, "GET", "/vulns?view=findings&kernel=inactive", viewer, nil).Body.String(); !strings.Contains(b, "1 finding") {
		t.Error("kernel=inactive does not list the container kernel group")
	}
	// the proposal page: kernel lines with the note, only curl in the command, no reboot hint
	prop := do(e, "GET", "/proposals/1", viewer, nil).Body.String()
	for _, want := range []string{"no effect in a container", "apt-get update &amp;&amp; apt-get install --only-upgrade curl", "linux-image-6.8.0-87-generic"} {
		if !strings.Contains(prop, want) {
			t.Errorf("proposal page lacks %q", want)
		}
	}
	for _, not := range []string{"Reboot required", "new kernel (see below)"} {
		if strings.Contains(prop, not) {
			t.Errorf("proposal page has %q on a container", not)
		}
	}
	// the proposal list shows the tier without the kernel CVE
	if !strings.Contains(prop, "Container: kernel packages have no effect here") {
		t.Errorf("proposal page reason chips:\n%s", prop)
	}
}

func TestNotAContainerHostPagesUnchanged(t *testing.T) {
	t.Parallel()
	for _, virt := range []string{"", "none"} {
		e := containerWebEnv(t, virt)
		host := do(e, "GET", "/hosts/u1", viewer, nil).Body.String()
		if strings.Contains(host, "container") && strings.Contains(host, "This host is a container") {
			t.Errorf("virt %q: container banner", virt)
		}
		prop := do(e, "GET", "/proposals/1", viewer, nil).Body.String()
		if strings.Contains(prop, "no effect in a container") || !strings.Contains(prop, "Reboot required") {
			t.Errorf("virt %q: proposal page changed", virt)
		}
	}
}
