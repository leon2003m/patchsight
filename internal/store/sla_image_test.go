package store

import (
	"testing"
	"time"
)

func (e *imgEnv) overdue(sc Scope) Overdue {
	e.t.Helper()
	o, err := e.s.OverdueImagesScoped(e.ctx, sc, slaDays)
	if err != nil {
		e.t.Fatal(err)
	}
	return o
}

func (e *imgEnv) list(sc Scope, f OverdueFilter) []OverdueRow {
	e.t.Helper()
	f.Source = OverdueImages
	rs, err := e.s.OverdueListScoped(e.ctx, sc, slaDays, f)
	if err != nil {
		e.t.Fatal(err)
	}
	return rs
}

func (e *imgEnv) assess(host, image, vuln, state string, expires time.Time) {
	e.t.Helper()
	exp := ""
	if state == "not_affected" {
		exp = expires.UTC().Format(expiryLayout)
	}
	insertRow(e.t, e.s.db, "assessments", map[string]any{"host": host, "image": image, "vuln_id": vuln, "state": state, "actor": "t",
		"created_at": e.clock.UTC().Format(expiryLayout), "expires_at": exp})
}

// lowImg is an image finding of the rest SLA tier.
func lowImg(vuln, pkg string) Finding {
	f := ifnd(vuln, pkg, "1", "LOW", "2")
	f.AttackVector, f.Impact, f.PrivRequired = VecLocal, ImpactDoS, PrivLow
	return f
}

// An image finding with no fix is never overdue. The clock starts at the scan that showed the fix, and
// one image on two hosts is one finding.
func TestSLAImageClockStartsAtFix(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")), host("b", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", ""))
	e.clock = e.clock.Add(400 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("no fix: %+v", o)
	}
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(6 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("6 days after the fix: %+v", o)
	}
	e.clock = e.clock.Add(2 * day)
	o := e.overdue(AllScope)
	if o.Total != 1 || o.ByTier != [SLATiers]int{1, 0, 0} {
		t.Fatalf("8 days after the fix: %+v", o)
	}
	rs := e.list(AllScope, OverdueFilter{Tier: -1})
	if len(rs) != 1 || rs[0].VulnID != "CVE-1" || rs[0].Where != "r/web" || rs[0].Digest != d || rs[0].Days != 1 || rs[0].Pkg != "libx" {
		t.Fatalf("list: %+v", rs)
	}
	if o, err := e.s.OverdueScoped(e.ctx, AllScope, slaDays, 5); err != nil || o.Total != 0 {
		t.Fatalf("host findings must not count image findings: %+v %v", o, err)
	}
}

// The kept totals follow a commit and the clock: the same call answers the same, and a scan or a later clock changes it.
func TestSLAImageTotalsKeptAndFresh(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(8 * day)
	if a, b := e.overdue(AllScope), e.overdue(AllScope); a.Total != 1 || b.Total != 1 {
		t.Fatalf("first calls: %+v %+v", a, b)
	}
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"), ifnd("CVE-2", "liby", "1", "CRITICAL", "2"))
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("new finding is not overdue yet: %+v", o)
	}
	e.clock = e.clock.Add(8 * day)
	if o := e.overdue(AllScope); o.Total != 2 {
		t.Fatalf("after 8 more days: %+v", o)
	}
}

// An image that no container runs any more is not measured.
func TestSLAImageRetiredNotCounted(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(30 * day)
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("running: %+v", o)
	}
	e.snap(host("a"))
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("not running: %+v", o)
	}
}

// KEV restarts the clock at the time of the KEV entry and moves the finding to the act-now tier. An
// assessment exempts it only when every host that runs the image has one.
func TestSLAImageKEVAndAssessment(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")), host("b", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"), lowImg("CVE-2", "liby"), ifnd("CVE-3", "libz", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(10 * day)
	if o := e.overdue(AllScope); o.ByTier != [SLATiers]int{2, 0, 0} || o.Total != 2 { // CVE-1 and CVE-3 (act-now, 7 days)
		t.Fatalf("10 days: %+v", o)
	}
	e.assess("a", "r/web", "CVE-1", "not_affected", e.clock.Add(30*day))
	if o := e.overdue(AllScope); o.Total != 2 {
		t.Fatalf("one host of two assessed: %+v", o)
	}
	e.assess("b", "r/web", "CVE-1", "not_affected", e.clock.Add(30*day))
	if o := e.overdue(AllScope); o.Total != 1 || o.ByTier != [SLATiers]int{1, 0, 0} {
		t.Fatalf("both hosts assessed: %+v", o)
	}
	if err := e.s.ReplaceKEV(e.ctx, []KEVRow{{CVE: "CVE-2", DateAdded: "2026-12-01"}}, "2026-12-01"); err != nil {
		t.Fatal(err)
	}
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("KEV restarts the clock: %+v", o)
	}
	e.clock = e.clock.Add(8 * day)
	if o := e.overdue(AllScope); o.Total != 2 || o.ByTier != [SLATiers]int{2, 0, 0} {
		t.Fatalf("KEV clock ran out: %+v", o)
	}
	for _, key := range []string{"", "due", "cve", "where", "pkg", "fixed"} {
		for _, walk := range []bool{false, true} {
			if n := len(e.list(AllScope, OverdueFilter{Tier: -1, Sort: key, Desc: true, forceWalk: walk})); n != 2 {
				t.Fatalf("sort %q walk=%v: list size %d", key, walk, n)
			}
		}
	}
}

// The scope narrows images to the ones that run on the visible hosts.
func TestSLAImageScope(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(1), imgDig(2)
	e.snap(host("a", ctr("web", d1, "r/web", "")), host("b", ctr("db", d2, "r/db", "")))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.scan(d2, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"), ifnd("CVE-2", "libx", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(10 * day)
	if o := e.overdue(AllScope); o.Total != 3 {
		t.Fatalf("all: %+v", o)
	}
	if o, err := e.s.HostOverdueImages(e.ctx, AllScope, "b", slaDays); err != nil || o.Total != 2 {
		t.Fatalf("host b: %+v %v", o, err)
	}
	if o, err := e.s.HostOverdueImages(e.ctx, AllScope, "a", slaDays); err != nil || o.Total != 1 {
		t.Fatalf("host a: %+v %v", o, err)
	}
}

// The list is sorted and paged in SQL over every overdue finding.
func TestSLAImageListSortPage(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(1)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-3", "libc", "1", "CRITICAL", "2"), ifnd("CVE-1", "liba", "1", "CRITICAL", "2"), ifnd("CVE-2", "libb", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(10 * day)
	ids := func(f OverdueFilter) string {
		s := ""
		for _, r := range e.list(AllScope, f) {
			s += r.VulnID + " "
		}
		return s
	}
	if got := ids(OverdueFilter{Tier: -1, Sort: "cve"}); got != "CVE-1 CVE-2 CVE-3 " {
		t.Errorf("cve asc: %q", got)
	}
	if got := ids(OverdueFilter{Tier: -1, Sort: "pkg", Desc: true}); got != "CVE-3 CVE-2 CVE-1 " {
		t.Errorf("pkg desc: %q", got)
	}
	if got := ids(OverdueFilter{Tier: -1, Sort: "cve", Offset: 1, Limit: 1}); got != "CVE-2 " {
		t.Errorf("page 2 of 1: %q", got)
	}
	if got := ids(OverdueFilter{Tier: 1}); got != "" {
		t.Errorf("other tier: %q", got)
	}
}

// One digest can be asked for alone, in the count and in the list.
func TestSLAImageOneDigest(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(1), imgDig(2)
	e.snap(host("a", ctr("web", d1, "r/web", ""), ctr("db", d2, "r/db", "")))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"))
	e.scan(d2, nil, ifnd("CVE-1", "libx", "1", "CRITICAL", "2"), ifnd("CVE-2", "libx", "1", "CRITICAL", "2"))
	e.clock = e.clock.Add(10 * day)
	o, err := e.s.ImageOverdue(e.ctx, AllScope, d2, slaDays)
	if err != nil || o.Total != 2 {
		t.Fatalf("d2: %+v %v", o, err)
	}
	if rs := e.list(AllScope, OverdueFilter{Tier: -1, Digest: d1}); len(rs) != 1 || rs[0].Digest != d1 {
		t.Fatalf("list of d1: %+v", rs)
	}
}
