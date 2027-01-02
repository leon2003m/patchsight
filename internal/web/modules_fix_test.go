package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A version file and a git checkout can share a path: each module opens its own page. A module that is not covered and has
// no finding shows its open CVEs as unknown, not as 0.
func TestModulesPageSharedPathAndUnknownCount(t *testing.T) {
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
			{Ecosystem: "probe", Name: "glpi", Version: "10.0.15", Path: "/opt/glpi", Count: 1, Main: true}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RecordGitCheckouts(ctx, "web1", []inventory.GitCheckout{{Path: "/opt/glpi", Remote: "https://github.com/glpi-project/glpi",
		Head: "0123456789abcdef", Describe: "10.0.15-3-g1a2b3c4", CommitDate: "2026-11-20"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/modules", viewer, nil).Body.String()
	if !strings.Contains(b, `data-label="Open CVEs">unknown<`) || strings.Contains(b, `data-label="Open CVEs">0<`) {
		t.Error("a module that is not covered shows a count")
	}
	d := do(e, "GET", "/module?host=web1&path=%2Fopt%2Fglpi&source=git-checkout", viewer, nil)
	if d.Code != 200 || !strings.Contains(d.Body.String(), "pkg:github/glpi-project/glpi@10.0.15") {
		t.Errorf("git module of a shared path: %d", d.Code)
	}
	if body := d.Body.String(); strings.Contains(body, "No open CVE is known") || !strings.Contains(body, "are unknown") {
		t.Error("a module that is not covered reads as without CVEs")
	}
}
