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

// A host upgraded to a new release keeps packages no archive carries: the host
// list labels them "orphaned" (own count, linked to the orphan filter), the
// vulns list says remove-or-replace, and the actionable link excludes them.
func TestOrphanedRendering(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "proxy", ZabbixID: "1", OS: inventory.OS{ID: "debian", Version: "12"},
		Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{
			{Name: "libssl1.1", Version: "1.1.1w-0", Origin: "dpkg-status"},
			{Name: "libthird", Version: "2.0", Origin: "Docker"}}}}}); err != nil {
		t.Fatal(err)
	}
	crit := func(pkg, ver, id string) store.Finding {
		return store.Finding{Pkg: pkg, Installed: ver, VulnID: id, Severity: "CRITICAL", FixedVersion: "9", Status: "affected", Title: "t " + id,
			SourceName: pkg, SourceVersion: ver, AttackVector: "network", PrivRequired: "none", Impact: store.ImpactCodeExec}
	}
	if err := e.st.SaveScan(ctx, "proxy", "h", "d", []store.Finding{
		crit("libssl1.1", "1.1.1w-0", "CVE-2026-0001"), crit("libthird", "2.0", "CVE-2026-0002")}); err != nil {
		t.Fatal(err)
	}
	e.srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	e.h = e.srv.Handler()

	hosts := do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, want := range []string{
		`href="/vulns?host=proxy&amp;location=host&amp;severity=CRITICAL&amp;orphan=only"`, `<b>1</b> critical, orphaned`,
		`href="/vulns?host=proxy&amp;location=host&amp;severity=CRITICAL&amp;fix=available&amp;kernel=active&amp;orphan=none"`, `<b>1</b> critical, fixable`,
	} {
		if !strings.Contains(hosts, want) {
			t.Errorf("hosts page lacks %q", want)
		}
	}
	only := do(e, "GET", "/vulns?view=findings&orphan=only", viewer, nil).Body.String()
	if !strings.Contains(only, "1 finding") || !strings.Contains(only, "CVE-2026-0001") || strings.Contains(only, "CVE-2026-0002") ||
		!strings.Contains(only, "remove or replace it") || !strings.Contains(only, `<option value="only" selected>`) {
		t.Errorf("orphan=only wrong:\n%s", only)
	}
	none := do(e, "GET", "/vulns?view=findings&orphan=none", viewer, nil).Body.String()
	if !strings.Contains(none, "1 finding") || strings.Contains(none, "CVE-2026-0001") || !strings.Contains(none, "CVE-2026-0002") {
		t.Error("orphan=none wrong")
	}
	if all := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String(); !strings.Contains(all, "2 finding") {
		t.Error("unfiltered list must keep every finding")
	}
}
