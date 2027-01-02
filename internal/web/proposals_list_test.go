package web

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"patchsight/internal/store"
)

// /proposals is sorted and paged on the server: a page holds only its rows, every
// header sorts over all proposals, and an unknown sort falls back to the ranking.
func TestProposalsListSortsAndPagesOnTheServer(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	var snaps []store.HostSnapshot
	for i := 0; i < 30; i++ {
		snaps = append(snaps, store.HostSnapshot{Name: fmt.Sprintf("pg%02d", i), ZabbixID: fmt.Sprint(100 + i)})
	}
	if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for i, s := range snaps {
		f := store.Finding{Pkg: "bash", Installed: "5", VulnID: fmt.Sprintf("CVE-2026-%d", i), Severity: "HIGH", FixedVersion: "6", Status: "fixed", Title: "t"}
		if err := e.st.SaveScan(ctx, s.Name, "h", "db", []store.Finding{f}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.SyncProposals(ctx, s.Name, ""); err != nil {
			t.Fatal(err)
		}
	}
	hostsOf := func(path string) []string {
		b := do(e, "GET", path, viewer, nil).Body.String()
		var out []string
		for _, m := range regexp.MustCompile(`<a href="/hosts/(pg\d+)">`).FindAllStringSubmatch(b, -1) {
			out = append(out, m[1])
		}
		return out
	}
	if got := hostsOf("/proposals?per=25"); len(got) != 25 {
		t.Errorf("page 1 holds %d rows, want 25", len(got))
	}
	if got := hostsOf("/proposals?per=25&page=2"); len(got) != 5 {
		t.Errorf("page 2 holds %d rows, want 5", len(got))
	}
	// the sort is over all rows, not the page: host descending starts with the last host
	if got := hostsOf("/proposals?sort=host&dir=desc&per=25"); len(got) != 25 || got[0] != "pg29" || got[24] != "pg05" {
		t.Errorf("host desc: %v", got)
	}
	if got := hostsOf("/proposals?sort=host&dir=asc&per=25&page=2"); len(got) != 5 || got[0] != "pg25" {
		t.Errorf("host asc page 2: %v", got)
	}
	for _, col := range []string{"state", "host", "id", "updated", "fix", "cves", "tier", "rank"} {
		for _, dir := range []string{"asc", "desc"} {
			p := "/proposals?sort=" + col + "&dir=" + dir + "&per=100"
			if w := do(e, "GET", p, viewer, nil); w.Code != 200 || len(hostsOf(p)) != 30 {
				t.Errorf("sort=%s dir=%s: %d", col, dir, w.Code)
			}
		}
	}
	if got := hostsOf("/proposals?per=100&sort=nonsense%27%3B--"); len(got) != 30 {
		t.Errorf("unknown sort: %d rows", len(got))
	}
}
