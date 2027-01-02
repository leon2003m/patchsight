package mcpapi

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

// The "Do now" card of /vulns and the do_now rows of list_fix_actions must count the same
// updates: apt packages, language packages (pypi, npm) and images. A host whose last scan
// failed stays in the answer and carries stale_data.
func TestListFixActionsDoNowParityWithPage(t *testing.T) {
	ctx := context.Background()
	f := fxFixture(t)
	if err := f.st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-2026-5002", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	lang := func(eco, pkg, inst, fixed, id string) store.Finding {
		return store.Finding{Ecosystem: eco, Pkg: pkg, Installed: inst, Path: "/opt/app", VulnID: id, Severity: "CRITICAL", FixedVersion: fixed, Status: "fixed",
			SourceName: pkg, SourceVersion: inst, AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: true}
	}
	zlib := store.Finding{Pkg: "zlib1g", Installed: "1", VulnID: "CVE-2026-5006", Severity: "MEDIUM", FixedVersion: "2", Status: "fixed", SourceName: "zlib", SourceVersion: "1",
		AttackVector: "local", PrivRequired: "low", Impact: "dos"}
	if err := f.st.SaveScan(ctx, "fx-pve", "h", "db", []store.Finding{zlib,
		lang("pypi", "requests", "2.0", "2.31.0", "CVE-2026-5002"), lang("npm", "lodash", "4.0.0", "4.17.21", "CVE-2026-5002"),
		lang("pypi", "requests", "1.0", "2.31.0", "CVE-2026-5002")}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SaveScanFailure(ctx, "fx-pve", "host is down"); err != nil { // the host is down: stale data
		t.Fatal(err)
	}
	gl, _, err := f.st.ListFindingsPage(ctx, store.AllScope, store.CombinedFilter{Park: true}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	fn := gl.Funnel
	rows := f.fix(t, uAll, map[string]any{"bucket": []string{"do_now"}, "limit": 200}).Actions
	units, images, language := map[string]bool{}, map[string]bool{}, 0
	for _, a := range rows {
		switch a.Location {
		case LocContainer:
			images[a.ImageDigest] = true
		case LocHostLanguage:
			language++
			units[a.Host+"|"+a.Ecosystem+"|"+a.Package+"|"+a.Installed] = true
			if a.Action != ActionManual || a.FixClear || a.Ecosystem == "" {
				t.Errorf("language row: %+v", a)
			}
			if !a.StaleData {
				t.Errorf("fx-pve scan failed, the row has no stale_data: %+v", a)
			}
		default:
			pkg := a.Package
			if a.Action == "kernel" {
				pkg = "kernel"
			}
			units[a.Host+"|deb|"+pkg] = true
		}
	}
	if language != 3 {
		t.Errorf("want 3 language rows (requests 2.0 and 1.0, lodash), got %d", language)
	}
	if len(units) != fn.UpdateCount || len(images) != fn.ImageCount {
		t.Errorf("page: %d package updates and %d images, tool: %d package updates and %d images", fn.UpdateCount, fn.ImageCount, len(units), len(images))
	}
	if fn.UpdateCount == 0 || fn.ImageCount == 0 {
		t.Errorf("the fixture lists no do-now updates: %+v", fn)
	}
	if got := f.fix(t, uAll, map[string]any{"bucket": []string{"do_now"}, "limit": 200, "host": "fx-pve"}); len(got.Hosts) == 0 || got.Hosts[0].LastScanOK {
		t.Errorf("fx-pve hosts: %+v", got.Hosts)
	}
}
