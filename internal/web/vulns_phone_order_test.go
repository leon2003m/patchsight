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

// A fixed kernel that is installed but not running is part of "Do now": reboot to activate.
func TestVulnsDoNowSaysReboot(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	yes := true
	pk := func(n, v string) inventory.Package {
		return inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v}
	}
	err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", RebootRequired: &yes, VirtContainer: "none",
		Packages: []inventory.Package{pk("linux-image-6.8.0-1-generic", "6.8.0-1.1"), pk("linux-image-6.8.0-2-generic", "6.8.0-2.2")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "d", []store.Finding{{Pkg: "linux-image-6.8.0-1-generic", Installed: "6.8.0-1.1", VulnID: "CVE-2026-R1",
		Severity: "HIGH", Status: "fixed", FixedVersion: "6.8.0-2.2", SourceName: "linux", SourceVersion: "6.8.0-1.1"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-R1", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	body := vulnsBody(e, "/vulns")
	if !strings.Contains(body, `<td>Reboot needed</td><td class="num"><a href="/vulns?kernel=reboot">1</a></td>`) {
		t.Errorf("Do now does not ask for the reboot")
	}
}

// On a phone the list of updates follows the Do now box before Matters and Background (CSS order).
func TestPhoneOrderOfDoNowList(t *testing.T) {
	t.Parallel()
	css, err := staticFS.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".funnelwrap #do-now { order: 1; }", "#do-now-list { order: 2; }", "#do-now-images { order: 3; }", "#matters { order: 4; }"} {
		if !strings.Contains(string(css), want) {
			t.Errorf("css lacks %q", want)
		}
	}
	e := locationEnv(t)
	if body := vulnsBody(e, "/vulns"); !strings.Contains(body, `<div class="funnelwrap">`) {
		t.Error("the funnel boxes and the update list are not in one wrapper")
	}
}

// "What to do now" on the host overview names a pending reboot, also when no package update is open.
func TestHostOverviewTodoNamesReboot(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	yes := true
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", RebootRequired: &yes, VirtContainer: "none"}}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	i := strings.Index(body, `id="todo"`)
	if i < 0 || !strings.Contains(body[i:], "Reboot the host.") {
		t.Errorf("What to do now does not mention the pending reboot")
	}
}

// The warning about containers that are not scanned is one folded line (count in the summary, the
// reason on tap), not a paragraph above every list.
func TestVulnsContainerCoverageWarningIsFolded(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	body := vulnsBody(e, "/vulns?view=findings&severity=LOW")
	i := strings.Index(body, `class="note warn ctrcov"`)
	if i < 0 {
		t.Fatal("no folded container coverage warning")
	}
	sum := body[i : i+strings.Index(body[i:], "</summary>")]
	if !strings.Contains(sum, "not scanned") || strings.Contains(sum, "Container findings come only from") {
		t.Errorf("summary: %s", sum)
	}
	if !strings.Contains(body[i:], "Container findings come only from containers whose image was scanned successfully") {
		t.Error("the reason is missing from the detail")
	}
}
