package store

import "testing"

// The host list holds exactly the findings the count holds (index part and exceptions), in the
// requested order and page, and one host alone has its own count.
func TestSLAHostListMatchesCount(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"), slaFinding("h1", "CVE-2", 1, "2"), slaFinding("h1", "CVE-3", 0, "2"))
	e.scan("h2", false, nil, slaFinding("h2", "CVE-1", 0, "2"), slaFinding("h2", "CVE-2", 1, "2"))
	e.advance(40 * day)
	e.assess("h1", "CVE-3", "not_affected", e.clock.Add(10*day))
	if err := e.s.ReplaceKEV(e.ctx, []KEVRow{{CVE: "CVE-2", DateAdded: "2026-12-01"}}, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	e.advance(12 * day)
	o := e.overdue(AllScope)
	list := func(sc Scope, f OverdueFilter) []OverdueRow {
		f.Source = OverdueHosts
		rs, err := e.s.OverdueListScoped(e.ctx, sc, slaDays, f)
		if err != nil {
			t.Fatalf("%+v %+v: %v", sc, f, err)
		}
		return rs
	}
	all := list(AllScope, OverdueFilter{Tier: -1, Limit: 50})
	if len(all) != o.Total || o.Total != 4 {
		t.Fatalf("list %d rows, count %+v", len(all), o)
	}
	if all[0].VulnID != "CVE-1" || all[0].Days != 45 || all[0].Where == "" || all[0].Pkg != "libx" {
		t.Errorf("first row %+v", all[0])
	}
	for _, tier := range []int{0, 1, 2} {
		if n := len(list(AllScope, OverdueFilter{Tier: tier, Limit: 50})); n != o.ByTier[tier] {
			t.Errorf("tier %d: %d rows, count %d", tier, n, o.ByTier[tier])
		}
	}
	for _, key := range []string{"", "tier", "due", "cve", "where", "pkg", "fixed"} {
		for _, desc := range []bool{false, true} {
			for _, walk := range []bool{false, true} { // walk: the page is read from an index in key order
				if n := len(list(AllScope, OverdueFilter{Tier: -1, Sort: key, Desc: desc, Limit: 50, forceWalk: walk})); n != o.Total {
					t.Errorf("sort %q desc=%v walk=%v: %d rows, count %d", key, desc, walk, n, o.Total)
				}
				if n := len(list(AllScope, OverdueFilter{Tier: 0, Sort: key, Desc: desc, Limit: 50, forceWalk: walk})); n != o.ByTier[0] {
					t.Errorf("sort %q desc=%v walk=%v tier 0: %d rows, count %d", key, desc, walk, n, o.ByTier[0])
				}
			}
		}
	}
	if w := list(AllScope, OverdueFilter{Tier: -1, Sort: "where", Desc: true, Limit: 2, Offset: 2, forceWalk: true}); len(w) != 2 || w[0].Where != "h1" {
		t.Errorf("walk page 2: %+v", w)
	}
	byHost := list(AllScope, OverdueFilter{Tier: -1, Sort: "where", Desc: true, Limit: 2})
	if len(byHost) != 2 || byHost[0].Where != "h2" {
		t.Errorf("by host desc: %+v", byHost)
	}
	if p2 := list(AllScope, OverdueFilter{Tier: -1, Sort: "where", Desc: true, Limit: 2, Offset: 2}); len(p2) != 2 || p2[0].Where != "h1" {
		t.Errorf("page 2: %+v", p2)
	}
	ho, err := e.s.HostOverdue(e.ctx, AllScope, "h2", slaDays)
	if err != nil || ho.Total != 2 {
		t.Fatalf("h2: %+v %v", ho, err)
	}
	if rs := list(AllScope.only("h2"), OverdueFilter{Tier: -1, Limit: 50}); len(rs) != 2 {
		t.Errorf("list of h2: %+v", rs)
	}
}

// A one-host scope binds its host by name next to the numbered values: an assessment of that host
// must still pause its finding (the time values must not be overwritten by the host name).
func TestSLAOneHostScopeKeepsTimes(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-3", 0, "2"))
	e.advance(40 * day)
	e.assess("h1", "CVE-3", "not_affected", e.clock.Add(10*day))
	o, err := e.s.HostOverdue(e.ctx, AllScope, "h1", slaDays)
	if err != nil || o.Total != 0 {
		t.Fatalf("assessed finding of one host: %+v %v", o, err)
	}
	e.advance(20 * day)
	o, err = e.s.HostOverdue(e.ctx, AllScope, "h1", slaDays)
	if err != nil || o.Total != 1 {
		t.Fatalf("expired 10 days ago, limit 7: %+v %v", o, err)
	}
}
