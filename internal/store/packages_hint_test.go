package store

import (
	"context"
	"reflect"
	"testing"
)

// The hint of the packages page (open groups per package name) from the stored groups equals the
// count of the full finding list, for every scope and several search texts, on a world with
// assessments, kernels, container hosts and tenants.
func TestOpenGroupsByPackageEqualsFindingList(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h00", VulnID: "CVE-2026-0001", State: AssessNotAffected, Justification: Justifications[0], Note: "n"}); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("c")} {
		for _, q := range []string{"ssl", "bash", "open", "legacy", "CVE-2026-000", "x"} {
			fl, err := s.ListFindingsFilteredScoped(ctx, sc, FindingFilter{Query: q}, 100000)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]int{}
			names := []string{"openssl", "libssl3", "bash", "legacy", "linux-image-6.1.0-18-amd64", "linux-libc-dev"}
			for _, f := range fl.Findings {
				want[f.Pkg]++
			}
			for k := range want {
				if !contains(names, k) {
					delete(want, k)
				}
			}
			got, err := s.OpenGroupsByPackageScoped(ctx, sc, q, names)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s q=%q: stored %v, list %v", sc.json(), q, got, want)
			}
			total += len(got)
		}
	}
	if total == 0 {
		t.Error("nothing was counted: the test checks nothing")
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
