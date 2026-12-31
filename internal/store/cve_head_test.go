package store

import (
	"context"
	"testing"
)

// The header of the CVE page from the counts and the grouped read equals the header folded from the rows, for every scope
// (a CVE without an assessment: the fast read applies only then).
func TestCVEHeadFastEqualsRows(t *testing.T) {
	t.Parallel()
	s := keyedAffectedEnv(t)
	ctx := context.Background()
	for name, sc := range map[string]Scope{"all": AllScope, "a": TenantScope("a"), "b": TenantScope("b"), "ab": TenantScope("a", "b"), "none": TenantScope("zz")} {
		fast, err := s.CVEHeadScoped(ctx, sc, "CVE-K")
		if err != nil {
			t.Fatal(err)
		}
		l, err := s.ListCombinedScoped(ctx, sc, CombinedFilter{CVE: "CVE-K"}, CVEHeadWide)
		if err != nil {
			t.Fatal(err)
		}
		wide := headFromRows(l)
		if fast.Wide || !wide.Wide {
			t.Fatalf("%s: the fast read must not be the wide one (%v %v)", name, fast.Wide, wide.Wide)
		}
		if fast.Open != wide.Open || fast.Hosts != wide.Hosts || fast.WorstTier != wide.WorstTier || fast.WorstSeverity != wide.WorstSeverity ||
			fast.WithFix != wide.WithFix || fast.NoFix != wide.NoFix || fast.RemoteUnauth != wide.RemoteUnauth || fast.HasDeb != wide.HasDeb || len(fast.Assessed) != len(wide.Assessed) {
			t.Fatalf("%s: fast %+v wide %+v", name, fast, wide)
		}
		if len(wide.Rows) > 0 && fast.Rows[0].Host != wide.Rows[0].Host {
			t.Fatalf("%s: first row %s %s", name, fast.Rows[0].Host, wide.Rows[0].Host)
		}
	}
	// a CVE with an assessment takes the wide read
	if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: "p01", VulnID: "CVE-K", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	h, err := s.CVEHeadScoped(ctx, AllScope, "CVE-K")
	if err != nil || !h.Wide || len(h.Assessed) != 1 {
		t.Fatalf("with an assessment: %+v %v", h, err)
	}
}
