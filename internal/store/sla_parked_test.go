package store

import "testing"

// The overdue counts and lists leave a parked host out at once, also while its
// finding lives are still open; unpark brings it back.
func TestSLAParkedHostLeftOut(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"))
	e.scan("h2", false, nil, slaFinding("h2", "CVE-1", 0, "2"), slaFinding("h2", "CVE-2", 0, "2"))
	// an assessment that has expired: CVE-2 takes the exception path of the query and stays overdue
	e.assess("h2", "CVE-2", "not_affected", e.clock)
	e.advance(8 * day)

	check := func(step string, total, ofH2 int) {
		t.Helper()
		o := e.overdue(AllScope)
		if o.Total != total || len(o.Items) != total {
			t.Errorf("%s: %+v, want %d", step, o, total)
		}
		for _, sortKey := range []string{"tier", "due", "cve", "where", "pkg", "fixed"} {
			rs, err := e.s.OverdueListScoped(e.ctx, AllScope, slaDays, OverdueFilter{Source: OverdueHosts, Tier: -1, Sort: sortKey, Total: o.Total, Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != total {
				t.Errorf("%s: list sort=%s has %d rows, want %d: %+v", step, sortKey, len(rs), total, rs)
			}
		}
		h2, err := e.s.HostOverdue(e.ctx, AllScope, "h2", slaDays)
		if err != nil {
			t.Fatal(err)
		}
		if h2.Total != ofH2 {
			t.Errorf("%s: h2 alone %+v, want %d", step, h2, ofH2)
		}
	}
	check("before", 3, 2)
	if err := e.s.ParkHost(e.ctx, AllScope, "admin", "h2", "off on purpose"); err != nil {
		t.Fatal(err)
	}
	check("parked", 1, 0)
	if err := e.s.UnparkHost(e.ctx, AllScope, "admin", "z-h2"); err != nil {
		t.Fatal(err)
	}
	check("unparked", 3, 2)
}

// An image that runs only on a parked host is not overdue; an image that another
// host also runs still is.
func TestSLAParkedHostImages(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	only, shared := imgDig(1), imgDig(2)
	e.snap(host("a", ctr("own", only, "r/own", ""), ctr("web", shared, "r/web", "")), host("b", ctr("web", shared, "r/web", "")))
	e.scan(only, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.scan(shared, nil, ifnd("CVE-2", "liby", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(8 * day)
	if o := e.overdue(AllScope); o.Total != 2 {
		t.Fatalf("before: %+v", o)
	}
	if err := e.s.ParkHost(e.ctx, AllScope, "admin", "a", "off on purpose"); err != nil {
		t.Fatal(err)
	}
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Errorf("parked: %+v", o)
	}
	if rs := e.list(AllScope, OverdueFilter{Tier: -1}); len(rs) != 1 || rs[0].Digest != shared {
		t.Errorf("parked list: %+v", rs)
	}
	for dig, want := range map[string]int{only: 0, shared: 1} {
		o, err := e.s.ImageOverdue(e.ctx, AllScope, dig, slaDays)
		if err != nil {
			t.Fatal(err)
		}
		if o.Total != want {
			t.Errorf("image %s: %+v, want %d", dig, o, want)
		}
	}
	if err := e.s.UnparkHost(e.ctx, AllScope, "admin", "za"); err != nil {
		t.Fatal(err)
	}
	if o := e.overdue(AllScope); o.Total != 2 {
		t.Errorf("unparked: %+v", o)
	}
}

func TestParkDoesNotSilenceReusedName(t *testing.T) {
	e := newLifeEnv(t, "web")
	if err := e.s.ParkHost(e.ctx, AllScope, "admin", "web", "off"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{{Name: "web", ZabbixID: "replacement"}}); err != nil {
		t.Fatal(err)
	}
	e.scan("web", false, nil, slaFinding("web", "CVE-1", 0, "2"))
	e.advance(8 * day)
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("replacement missing: %+v", o)
	}
	if err := e.s.ParkHost(e.ctx, AllScope, "admin", "web", "off too"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.UnparkHost(e.ctx, AllScope, "admin", "replacement"); err != nil {
		t.Fatal(err)
	}
	if ids, err := e.s.ParkedIDs(e.ctx); err != nil || len(ids) != 1 || !ids["z-web"] {
		t.Fatalf("old park lost: %v %v", ids, err)
	}
}
