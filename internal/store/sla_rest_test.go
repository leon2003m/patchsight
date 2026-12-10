package store

import "testing"

// The rest tier is every tier rank from 2 up: plan, watch and unknown. Watch and unknown lives that
// are exceptions (KEV, assessment) must neither be missed nor taken from a count that never held them.
func TestSLARestTierCoversWatchAndUnknown(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	ids := []string{"CVE-P", "CVE-W", "CVE-U", "CVE-WK", "CVE-WA", "CVE-UA"}
	var fs []Finding
	for _, id := range ids {
		fs = append(fs, slaFinding("h1", id, 2, "2"))
	}
	e.scan("h1", false, nil, fs...)
	e.advance(100 * day) // past the rest limit of 90 days
	for id, rank := range map[string]int{"CVE-W": 3, "CVE-U": 4, "CVE-WK": 3, "CVE-WA": 3, "CVE-UA": 4} {
		hx(t, e.s, `UPDATE finding_life SET tier_rank=? WHERE vuln_id=?`, rank, id)
	}
	// WK is on KEV from now: act-now, new clock. WA and UA are exempt for 30 days.
	if err := e.s.ReplaceKEV(e.ctx, []KEVRow{{CVE: "CVE-WK", DateAdded: "2026-12-01"}}, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	e.assess("h1", "CVE-WA", "not_affected", e.clock.Add(30*day))
	e.assess("h1", "CVE-UA", "not_affected", e.clock.Add(30*day))
	o := e.overdue(AllScope)
	if o.Total != 3 || o.ByTier != [SLATiers]int{0, 0, 3} || len(o.Items) != 3 {
		t.Fatalf("plan, watch and unknown overdue: %+v", o)
	}
	for _, it := range o.Items {
		if it.Tier != 2 || it.Days != 10 || it.VulnID == "CVE-WK" || it.VulnID == "CVE-WA" || it.VulnID == "CVE-UA" {
			t.Errorf("item %+v", it)
		}
	}
	e.advance(8 * day) // the KEV clock of WK has run out (act-now, 7 days)
	o = e.overdue(AllScope)
	if o.Total != 4 || o.ByTier != [SLATiers]int{1, 0, 3} {
		t.Fatalf("after the KEV limit: %+v", o)
	}
	e.advance(25 * day) // both assessments expired 3 days ago: their clocks start again, they are not overdue
	o = e.overdue(AllScope)
	if o.ByTier[2] != 3 || o.ByTier[0] != 1 || o.Total != 4 {
		t.Fatalf("after the expiry: %+v", o)
	}
	e.advance(90 * day) // and now they are
	o = e.overdue(AllScope)
	if o.Total != 6 || o.ByTier[2] != 5 {
		t.Fatalf("long after the expiry: %+v", o)
	}
}
