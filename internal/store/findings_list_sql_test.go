package store

import (
	"context"
	"fmt"
	"testing"
)

func findingKey(f Finding) string {
	return fmt.Sprint(f.Host, "|", f.Ecosystem, "|", f.Pkg, "|", f.Installed, "|", f.VulnID, "|", f.Severity, "|", f.FixedVersion, "|", f.Status, "|", f.Title, "|",
		f.AttackVector, "|", f.Impact, "|", f.RemoteUnauth, "|", f.FirstSeen, "|", f.LastSeen)
}

// TestListFindingsHostSQLEqualsSlow: the list of one host (MCP list_vulns with a host) from the index equals the
// old path (every group of the host built and sorted in Go), for the first page, for cursor paging through the
// whole list, for every severity and scope, and after an assessment.
func TestListFindingsHostSQLEqualsSlow(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := perfWorld(t)
	ctx := context.Background()
	t.Cleanup(func() { useFindingsListSQL = true })
	check := func(label string) {
		t.Helper()
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("zzz")} {
			for i := 0; i < 10; i++ {
				host := fmt.Sprintf("h%02d", i)
				for _, sev := range []string{"", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
					for _, limit := range []int{1, 7, 1 << 20} {
						useFindingsListSQL = false
						want, wt, err := s.ListFindingsPageScoped(ctx, sc, host, sev, limit)
						useFindingsListSQL = true
						if err != nil {
							t.Fatal(err)
						}
						got, gt, err := s.ListFindingsPageScoped(ctx, sc, host, sev, limit)
						if err != nil {
							t.Fatal(err)
						}
						if wt != gt || len(want) != len(got) {
							t.Fatalf("%s %v %s %q limit %d: total %d/%d rows %d/%d", label, sc.json(), host, sev, limit, gt, wt, len(got), len(want))
						}
						for k := range got {
							if findingKey(got[k]) != findingKey(want[k]) {
								t.Fatalf("%s %v %s %q limit %d row %d:\n got %s\nwant %s", label, sc.json(), host, sev, limit, k, findingKey(got[k]), findingKey(want[k]))
							}
						}
					}
					// the cursor walk, page size 4
					walk := func(slow bool) (keys []string) {
						useFindingsListSQL = !slow
						var after *FindingCursor
						for {
							fs, _, err := s.ListFindingsAfterScoped(ctx, sc, host, sev, after, 4)
							if err != nil {
								t.Fatal(err)
							}
							for _, f := range fs {
								keys = append(keys, findingKey(f))
							}
							if len(fs) < 4 {
								return keys
							}
							c := CursorOf(fs[len(fs)-1])
							after = &c
						}
					}
					w, g := walk(true), walk(false)
					useFindingsListSQL = true
					if fmt.Sprint(w) != fmt.Sprint(g) {
						t.Fatalf("%s %v %s %q cursor walk differs:\n got %v\nwant %v", label, sc.json(), host, sev, g, w)
					}
				}
			}
		}
	}
	check("fresh")
	var host, vuln string
	if err := s.db.QueryRow(`SELECT host, vuln_id FROM finding_groups WHERE host='h03' ORDER BY vuln_id LIMIT 1`).Scan(&host, &vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "x@y", notAffected(host, vuln)); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
}
