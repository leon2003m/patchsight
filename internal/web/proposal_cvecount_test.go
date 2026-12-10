package web

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// A kernel CVE sits on several binary packages of one source, and a proposal stores
// one target per CVE and package: 592 CVEs on six packages are 3552 targets. The list
// column "CVEs" and the section of the proposal page must count CVEs, as the headline
// of the proposal page does.
func TestProposalCountsCVEsNotCVEPackagePairs(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "kern", ZabbixID: "7"}}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for _, p := range []string{"linux-headers-6.8.0-149", "linux-headers-6.8.0-149-generic", "linux-modules-6.8.0-149-generic"} {
		for _, c := range []string{"CVE-2026-0101", "CVE-2026-0102"} {
			fs = append(fs, store.Finding{Pkg: p, Installed: "6.8.0-149.149", VulnID: c, Severity: "HIGH", FixedVersion: "6.8.0-151.151", Status: "fixed", Title: "t",
				SourceName: "linux", SourceVersion: "6.8.0-149.149"})
		}
	}
	if err := e.st.SaveScan(ctx, "kern", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "kern", ""); err != nil {
		t.Fatal(err)
	}
	ps, err := e.st.ListProposals(ctx, 10)
	if err != nil || len(ps) != 1 || len(ps[0].Targets) != 6 {
		t.Fatalf("proposals: %+v %v", ps, err)
	}
	list := do(e, "GET", "/proposals", viewer, nil).Body.String()
	m := regexp.MustCompile(`<td class="num">(\d+)</td>`).FindStringSubmatch(list)
	if m == nil || m[1] != "2" {
		t.Errorf("list column CVEs = %v, want 2 (6 targets, 2 CVEs)", m)
	}
	page := do(e, "GET", "/proposals/"+strings.TrimSpace(regexp.MustCompile(`href="/proposals/(\d+)"`).FindStringSubmatch(list)[1]), viewer, nil).Body.String()
	if !strings.Contains(page, "CVEs fixed by this proposal (2 CVEs, 6 rows") {
		t.Error("proposal page does not separate CVEs from rows")
	}
}
