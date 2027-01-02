package statusapi

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

// TestSuggestionsDoNotChangeCounts: a "probably not affected" hint (cached
// preconditions plus a matching fact) is display only. The status API's open and
// not_affected counts stay exactly as without it; only a human assessment moves them.
func TestSuggestionsDoNotChangeCounts(t *testing.T) {
	s, h := tenantFixture(t, "a", "b")
	ctx := context.Background()
	fs := []store.Finding{{Pkg: "a", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t", Description: "advisory"}}
	if err := s.SaveScan(ctx, "alpha1", "h2", "db", fs); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ExtractionCandidates(ctx, 5)
	if err != nil || len(jobs) == 0 {
		t.Fatalf("%v %v", jobs, err)
	}
	if err := s.SaveExtraction(ctx, "CVE-1", jobs[0].Hash, []store.Precondition{{Fact: "a.b", Question: "q?", Safe: "false"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, store.AllScope, "admin@x", "alpha1", "a.b", "false", 0); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, store.AllScope, "alpha1"); m["CVE-1"] == nil || !m["CVE-1"].Probable {
		t.Fatalf("setup: no probable hint: %+v", m)
	}
	g := naHosts(t, do(h, "GET", "/api/v1/status").Body.String())
	if g["alpha1"].Findings == nil || g["alpha1"].Findings.High != 1 || g["alpha1"].NotAffected != 0 {
		t.Errorf("a hint changed the counts: %+v", g["alpha1"])
	}
}
