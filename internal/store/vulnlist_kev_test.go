package store

import (
	"context"
	"testing"
)

// The KEV tab of /fix reads the CVEs on KEV only, paged and sorted in SQL: its pages equal the KEV rows of the whole CVE
// list in the same order, for every sort and direction, scope and filter (with exception CVEs: assessments and VEX).
func TestCVEViewKEVOnlyEqualsFilteredList(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")}
	filters := []CombinedFilter{{Park: true}, {}, {Park: true, FindingFilter: FindingFilter{Host: "h00"}}, {Park: true, Priority: TierNow}}
	seen := 0
	for _, sc := range scopes {
		for _, f := range filters {
			for _, sk := range []string{"whynow", "id", "severity", "hosts", "pkgs", "fix", "epss"} {
				for _, desc := range []bool{false, true} {
					all, err := s.ListCVEPage(ctx, sc, f, CVESpec{Sort: sk, Desc: desc, Limit: 1 << 20})
					if err != nil {
						t.Fatal(err)
					}
					var want []CVEGroup
					for _, g := range all.Groups {
						if g.KEV {
							want = append(want, g)
						}
					}
					seen += len(want)
					for _, per := range []int{2, 100} {
						var got []CVEGroup
						for off := 0; off < len(want)+per; off += per {
							gl, err := s.ListCVEPage(ctx, sc, f, CVESpec{Sort: sk, Desc: desc, Offset: off, Limit: per, KEVOnly: true, Lean: true})
							if err != nil {
								t.Fatal(err)
							}
							if gl.CVEs != len(want) {
								t.Fatalf("%s %+v %s desc=%v per=%d off=%d: %d CVEs, want %d", sc.json(), f, sk, desc, per, off, gl.CVEs, len(want))
							}
							got = append(got, gl.Groups...)
						}
						if len(got) != len(want) {
							t.Fatalf("%s %+v %s desc=%v per=%d: %d rows, want %d", sc.json(), f, sk, desc, per, len(got), len(want))
						}
						for i := range want {
							if got[i].VulnID != want[i].VulnID || got[i].Hosts != want[i].Hosts || got[i].NoFix != want[i].NoFix || got[i].WorstSeverity != want[i].WorstSeverity {
								t.Fatalf("%s %+v %s desc=%v per=%d row %d: got %s want %s", sc.json(), f, sk, desc, per, i, got[i].VulnID, want[i].VulnID)
							}
						}
					}
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("the fixture has no KEV CVE in scope")
	}
}
