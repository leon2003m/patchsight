package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// The findings table has one closed details per row and keeps every sort key:
// the columns as header links, the detail fields in the "Also sort by" bar.
func TestVulnsFindingsCompactRow(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "c1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Pkg: "libx", Installed: "1", FixedVersion: "2", VulnID: "CVE-2026-7001", Severity: "HIGH", Status: "affected", Title: "a title",
		AttackVector: "network", PrivRequired: "none", UserInteraction: "none", Impact: store.ImpactCodeExec}
	if err := e.st.SaveScan(ctx, "c1", "h", "d", []store.Finding{f}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()
	body := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	i := strings.Index(body, `class="vtable vfind"`)
	if i < 0 {
		t.Fatal("no findings table")
	}
	tbl := body[i:]
	for _, want := range []string{
		`<details class="more"><summary>details</summary>`, "<strong>Attack path:</strong> network", `href="/cves/CVE-2026-7001"`,
		`href="/hosts/c1/assess?cve=CVE-2026-7001"`,
		`class="sortlink" href="/vulns?`, `sort=host`, `sort=package`, `sort=fix`, `sort=seen`, `sort=priority`, `sort=severity`,
	} {
		if !strings.Contains(tbl, want) {
			t.Errorf("findings table lacks %q", want)
		}
	}
	if strings.Contains(tbl, `<details class="more" open`) {
		t.Error("the row details must be closed by default")
	}
	// the sort keys of the detail fields stay reachable without a column
	for _, k := range []string{"whynow", "attack", "vex", "status"} {
		if !strings.Contains(body, `sort=`+k) {
			t.Errorf("no sort link for %s", k)
		}
	}
	if !strings.Contains(body, "Also sort by") || !strings.Contains(body, "Items per page") {
		t.Error("sort bar or page-size selector missing")
	}
	if w := do(e, "GET", "/vulns?view=findings&sort=attack&dir=desc", viewer, nil); w.Code != 200 {
		t.Errorf("sort by a detail key: status %d", w.Code)
	}
}

// A version on many hosts shows the first names and folds the rest in a closed details.
func TestPackagesHostListFolds(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	var snaps []store.HostSnapshot
	for i := 0; i < 10; i++ {
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("fh%02d", i), ZabbixID: fmt.Sprint(100 + i),
			Packages: []inventory.Package{pk("libfold", "1.0", "libfold")}})
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/packages?q=libfold", viewer, nil).Body.String()
	if !strings.Contains(body, `<details class="more"><summary>+4 more</summary>`) {
		t.Errorf("no folded host list:\n%s", body)
	}
	if !strings.Contains(body, `href="/hosts/fh09"`) {
		t.Error("a folded host must stay reachable")
	}
}
