package store

import "testing"

// Findings without an exception come from the index count, the ones with an assessment or a KEV
// entry from the full computation. The sum and the item list must hold both.
func TestSLAMixedExceptionsAndPlain(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"), slaFinding("h1", "CVE-2", 1, "2"), slaFinding("h1", "CVE-3", 0, "2"))
	e.scan("h2", false, nil, slaFinding("h2", "CVE-1", 0, "2"), slaFinding("h2", "CVE-2", 1, "2"))
	e.advance(40 * day)
	// CVE-3 on h1 is exempt, CVE-2 on both hosts is on KEV since today (clock restarts, act-now)
	e.assess("h1", "CVE-3", "not_affected", e.clock.Add(10*day))
	if err := e.s.ReplaceKEV(e.ctx, []KEVRow{{CVE: "CVE-2", DateAdded: "2026-12-01"}}, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	o := e.overdue(AllScope)
	if o.Total != 2 || o.ByTier != [SLATiers]int{2, 0, 0} || len(o.Items) != 2 {
		t.Fatalf("40 days after the fix: %+v", o)
	}
	for _, it := range o.Items {
		if it.VulnID != "CVE-1" || it.Tier != 0 || it.Days != 33 {
			t.Errorf("item %+v", it)
		}
	}
	e.advance(12 * day) // KEV clock ran out; the assessment expired 2 days ago, so CVE-3 starts again and is not overdue
	o = e.overdue(AllScope)
	if o.Total != 4 || o.ByTier != [SLATiers]int{4, 0, 0} {
		t.Fatalf("52 days after the fix: %+v", o)
	}
	if len(o.Items) != 4 || o.Items[0].VulnID != "CVE-1" || o.Items[0].Days != 45 || o.Items[3].VulnID != "CVE-2" || o.Items[3].Days != 5 {
		t.Errorf("items: %+v", o.Items)
	}
}
