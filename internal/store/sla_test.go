package store

import (
	"testing"
	"time"
)

var slaDays = [SLATiers]int{7, 30, 90}

// slaFinding is a finding of the wanted SLA tier: 0 remote code execution, 1 local privilege
// escalation, 2 low severity. fix "" = no fix.
func slaFinding(host, vuln string, tier int, fix string) Finding {
	f := lf(host, vuln, "libx", "1")
	f.FixedVersion = fix
	switch tier {
	case 1:
		f.AttackVector, f.Impact, f.PrivRequired = VecLocal, ImpactPrivesc, PrivLow
	case 2:
		f.Severity = "LOW"
		f.AttackVector, f.Impact, f.PrivRequired = VecLocal, ImpactDoS, PrivLow
	}
	return f
}

func (e *lifeEnv) overdue(sc Scope) Overdue {
	e.t.Helper()
	o, err := e.s.OverdueScoped(e.ctx, sc, slaDays, 10)
	if err != nil {
		e.t.Fatal(err)
	}
	return o
}

func (e *lifeEnv) assess(host, vuln, state string, expires time.Time) {
	e.t.Helper()
	exp := ""
	if state == "not_affected" {
		exp = expires.UTC().Format(expiryLayout)
	}
	insertRow(e.t, e.s.db, "assessments", map[string]any{"host": host, "vuln_id": vuln, "state": state, "actor": "t",
		"created_at": e.clock.UTC().Format(expiryLayout), "expires_at": exp})
}

// A finding with no fix is never overdue, however old it is.
func TestSLANoFixNeverOverdue(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, ""))
	e.advance(400 * day)
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, ""))
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("overdue without a fix: %+v", o)
	}
}

// The clock starts when the fix first showed up, not at first_seen, and a finding is overdue only
// after its tier limit.
func TestSLAClockStartsAtFix(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, ""))
	e.advance(20 * day) // 20 days open without a fix
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"))
	e.advance(6 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("6 days after the fix: %+v", o)
	}
	e.advance(2 * day)
	o := e.overdue(AllScope)
	if o.Total != 1 || o.ByTier != [SLATiers]int{1, 0, 0} || len(o.Items) != 1 || o.Items[0].VulnID != "CVE-1" || o.Items[0].Host != "h1" || o.Items[0].Days != 1 {
		t.Fatalf("8 days after the fix: %+v", o)
	}
}

// Each tier has its own limit.
func TestSLATierLimits(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"), slaFinding("h1", "CVE-2", 1, "2"), slaFinding("h1", "CVE-3", 2, "2"))
	for _, c := range []struct {
		after time.Duration
		want  [SLATiers]int
	}{{8 * day, [SLATiers]int{1, 0, 0}}, {31 * day, [SLATiers]int{1, 1, 0}}, {91 * day, [SLATiers]int{1, 1, 1}}} {
		e.clock = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC).Add(c.after)
		if o := e.overdue(AllScope); o.ByTier != c.want {
			t.Errorf("after %v: %v, want %v", c.after, o.ByTier, c.want)
		}
	}
}

// A current not_affected assessment exempts the finding. At its expiry the clock starts again.
// Other states do not pause.
func TestSLAAssessmentPauses(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"))
	e.advance(10 * day)
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("before the assessment: %+v", o)
	}
	e.assess("h1", "CVE-1", "affected", time.Time{})
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("an affected assessment must not pause: %+v", o)
	}
	e.assess("h1", "CVE-1", "not_affected", e.clock.Add(30*day))
	e.advance(29 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("paused: %+v", o)
	}
	e.advance(2 * day) // 1 day after the expiry
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("1 day after the expiry the clock is new: %+v", o)
	}
	e.advance(7 * day)
	if o := e.overdue(AllScope); o.Total != 1 || o.Items[0].Days != 1 {
		t.Fatalf("8 days after the expiry: %+v", o)
	}
}

// A parked finding has no fix and is exempt. When a fix comes, the clock starts then.
func TestSLAParkedExempt(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.s.SetParkDays(30)
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, ""))
	e.advance(100 * day) // parked
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("parked: %+v", o)
	}
	e.scan("h1", false, nil, slaFinding("h1", "CVE-1", 0, "2"))
	e.advance(3 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("3 days after the fix: %+v", o)
	}
}

// A new KEV entry moves a finding to the act-now tier and restarts its clock at that time.
func TestSLAKEVRestartsClock(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1")
	e.scan("h1", false, nil, slaFinding("h1", "CVE-2", 1, "2"))
	e.advance(20 * day) // over the act-now limit, inside the high limit
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("high tier at 20 days: %+v", o)
	}
	if err := e.s.ReplaceKEV(e.ctx, []KEVRow{{CVE: "CVE-2", DateAdded: "2026-11-15"}}, "2026-11-15"); err != nil {
		t.Fatal(err)
	}
	e.advance(6 * day)
	if o := e.overdue(AllScope); o.Total != 0 {
		t.Fatalf("6 days after the KEV entry: %+v", o)
	}
	e.advance(2 * day)
	if o := e.overdue(AllScope); o.ByTier != [SLATiers]int{1, 0, 0} {
		t.Fatalf("8 days after the KEV entry: %+v", o)
	}
}

// A scope sees only the overdue findings of its own hosts.
func TestSLAScoped(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t)
	if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "z-a1", TenantID: "a"}, {Name: "b1", ZabbixID: "z-b1", TenantID: "b"}, {Name: "n1", ZabbixID: "z-n1"},
	}); err != nil {
		t.Fatal(err)
	}
	e.scan("a1", false, nil, slaFinding("a1", "CVE-1", 0, "2"), slaFinding("a1", "CVE-2", 0, "2"))
	e.scan("b1", false, nil, slaFinding("b1", "CVE-3", 0, "2"))
	e.scan("n1", false, nil, slaFinding("n1", "CVE-4", 0, "2"))
	e.advance(10 * day)
	for _, c := range []struct {
		sc   Scope
		want int
	}{{AllScope, 4}, {TenantScope("a"), 2}, {TenantScope("b"), 1}, {TenantScope("a", "b"), 3}, {TenantScope("x"), 0}, {Scope{}, 0}} {
		if o := e.overdue(c.sc); o.Total != c.want {
			t.Errorf("scope %+v: %d, want %d", c.sc, o.Total, c.want)
		}
	}
	if o := e.overdue(TenantScope("b")); len(o.Items) != 1 || o.Items[0].VulnID != "CVE-3" {
		t.Errorf("tenant b items: %+v", o.Items)
	}
}
