package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// refUpdates sorts the whole urgency-ordered list of updates as the page /fix did before the store paged it: a stable sort
// on one column, ties in the urgency order.
func refUpdates(list []FunnelUpdate, sortKey string, desc bool) []FunnelUpdate {
	list = slices.Clone(list)
	key := map[string]func(a, b FunnelUpdate) int{
		"host":      func(a, b FunnelUpdate) int { return strings.Compare(a.Host, b.Host) },
		"package":   func(a, b FunnelUpdate) int { return strings.Compare(a.Package, b.Package) },
		"installed": func(a, b FunnelUpdate) int { return strings.Compare(a.Installed, b.Installed) },
		"fixed":     func(a, b FunnelUpdate) int { return strings.Compare(a.FixedIn, b.FixedIn) },
		"cves":      func(a, b FunnelUpdate) int { return a.CVEs - b.CVEs },
		"worst":     func(a, b FunnelUpdate) int { return rankOf(severityRank, a.Worst) - rankOf(severityRank, b.Worst) },
	}[sortKey]
	if key == nil {
		return list
	}
	slices.SortStableFunc(list, func(a, b FunnelUpdate) int {
		if desc {
			return key(b, a)
		}
		return key(a, b)
	})
	return list
}

func updKey(u FunnelUpdate) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s", u.Host, u.Ecosystem, u.Package, u.Installed, u.FixedIn, u.CVEs, u.Worst)
}

// TestFunnelUpdatesPageEqualsSortedList: a page of the update list (sorted and cut in the store) equals the page of the whole
// list sorted in Go, for every sort key, direction and page, for all hosts and the tenants, also with an assessment.
func TestFunnelUpdatesPageEqualsSortedList(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("b")}
	check := func(step string) {
		t.Helper()
		for _, sc := range scopes {
			f := CombinedFilter{Park: true}
			ff := f
			ff.scope = sc
			all, err := s.funnelUnits(ctx, sc, ff)
			if err != nil {
				t.Fatal(err)
			}
			for _, sk := range []string{"urgent", "host", "package", "installed", "fixed", "cves", "worst"} {
				for _, desc := range []bool{false, true} {
					want := refUpdates(all, sk, desc)
					for _, per := range []int{3, 10} {
						for off := 0; off < len(want)+per; off += per {
							gl, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1, Funnel: FunnelPages{Updates: FunnelPage{Sort: sk, Desc: desc, Offset: off, Limit: per}}})
							if err != nil {
								t.Fatal(err)
							}
							exp := want[min(off, len(want)):min(off+per, len(want))]
							if gl.Funnel.UpdateCount != len(all) || len(gl.Funnel.Updates) != len(exp) {
								t.Fatalf("%s %s %s desc=%v off=%d per=%d: count %d/%d rows %d/%d", step, sc.json(), sk, desc, off, per, gl.Funnel.UpdateCount, len(all), len(gl.Funnel.Updates), len(exp))
							}
							for i := range exp {
								if updKey(gl.Funnel.Updates[i]) != updKey(exp[i]) {
									t.Fatalf("%s %s %s desc=%v off=%d per=%d row %d: got %s want %s", step, sc.json(), sk, desc, off, per, i, updKey(gl.Funnel.Updates[i]), updKey(exp[i]))
								}
							}
						}
					}
				}
			}
		}
	}
	check("start")
	var host, vuln string
	if err := s.db.QueryRow(`SELECT host, vuln_id FROM finding_groups WHERE hasfix=1 AND tier_rank=0 ORDER BY host, vuln_id LIMIT 1`).Scan(&host, &vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: host, VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
}

// TestFunnelImagesPageEqualsSortedList: the same for the image list.
func TestFunnelImagesPageEqualsSortedList(t *testing.T) {
	t.Parallel()
	e := imageUnitEnv(t)
	ctx := context.Background()
	// five more image units on the two hosts, with several containers each, so that the sorts have ties and distinct keys
	snap := func(name, id string, cs ...inventory.Container) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: id, ContainersKnown: true, Containers: cs,
			Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	var ca, cb []inventory.Container
	ca = append(ca, ctr("web-1", digA, "r/web", ""), ctr("web-2", digA, "r/web", ""))
	cb = append(cb, ctr("web-3", digA, "r/web", ""), ctr("db-1", digB, "r/db", ""))
	for i, c := range "cdefg" {
		dig := "sha256:" + strings.Repeat(string(c), 64)
		name := "app-" + string(c)
		for k := 0; k <= i%3; k++ {
			if k%2 == 0 {
				ca = append(ca, ctr(fmt.Sprintf("%s-%d", name, k), dig, "r/"+name, ""))
			} else {
				cb = append(cb, ctr(fmt.Sprintf("%s-%d", name, k), dig, "r/"+name, ""))
			}
		}
		fs := []Finding{{Pkg: "libz", Installed: "1", VulnID: "CVE-Z" + string(c), Severity: []string{"CRITICAL", "HIGH", "MEDIUM"}[i%3], FixedVersion: "9", Status: "affected",
			AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec, RemoteUnauth: true}}
		for j := 0; j < i%2+1; j++ {
			fs = append(fs, Finding{Pkg: fmt.Sprintf("libq%d", j), Installed: "1", VulnID: fmt.Sprintf("CVE-Q%s%d", string(c), j), Severity: "HIGH", FixedVersion: "9", Status: "affected",
				AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec, RemoteUnauth: true})
		}
		if err := e.s.SaveImageScan(ctx, dig, "r/"+name+"@"+dig, "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{snap("a", "1", ca...), snap("b", "2", cb...)}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-X2", DateAdded: "2026-01-01"}, {CVE: "CVE-Y1", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	f := CombinedFilter{Park: true}
	base, err := e.s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Funnel.Images) < 5 {
		t.Fatalf("need five image units, have %d", len(base.Funnel.Images))
	}
	for _, sk := range []string{"urgent", "image", "containers", "cves", "findings", "worst"} {
		for _, desc := range []bool{false, true} {
			var got []string
			for off := 0; off < 12; off++ {
				gl, err := e.s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 1, Funnel: FunnelPages{Images: FunnelPage{Sort: sk, Desc: desc, Offset: off, Limit: 1}}})
				if err != nil {
					t.Fatal(err)
				}
				if gl.Funnel.ImageCount != len(base.Funnel.Images) || gl.Funnel.ImagesTruncated {
					t.Fatalf("%s: image count %d truncated %v", sk, gl.Funnel.ImageCount, gl.Funnel.ImagesTruncated)
				}
				for _, u := range gl.Funnel.Images {
					got = append(got, u.Digest)
				}
			}
			want := slices.Clone(base.Funnel.Images)
			cmpf := map[string]func(a, b FunnelImage) int{
				"image":      func(a, b FunnelImage) int { return strings.Compare(a.Ref, b.Ref) },
				"containers": func(a, b FunnelImage) int { return len(a.Containers) - len(b.Containers) },
				"cves":       func(a, b FunnelImage) int { return a.CVEs - b.CVEs },
				"findings":   func(a, b FunnelImage) int { return a.Findings - b.Findings },
				"worst":      func(a, b FunnelImage) int { return a.WorstRank() - b.WorstRank() },
			}[sk]
			if cmpf != nil {
				slices.SortStableFunc(want, func(a, b FunnelImage) int {
					if desc {
						return cmpf(b, a)
					}
					return cmpf(a, b)
				})
			}
			var w []string
			for _, u := range want {
				w = append(w, u.Digest)
			}
			if !slices.Equal(got, w) {
				t.Errorf("%s desc=%v: pages %v, sorted list %v", sk, desc, got, w)
			}
		}
	}
}
