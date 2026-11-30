package proposalnotify

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// scanAll gives every host of the tenant env the finding CVE-2026-7 (no fix, so
// no proposal is involved) and lets the loop see every target once, so the
// cursors start at the end of the history.
func (e *tenantEnv) scanAll(l *Loop) {
	e.t.Helper()
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		f := store.Finding{Pkg: "gitlab", Installed: "1", VulnID: "CVE-2026-7", Severity: "CRITICAL", Status: "affected", Title: "t"}
		if err := e.st.SaveScan(context.Background(), h, "h", "db", []store.Finding{f}); err != nil {
			e.t.Fatal(err)
		}
	}
	l.Tick(context.Background())
}

func (e *tenantEnv) assess(host, state, note string) {
	e.t.Helper()
	in := store.AssessInput{Host: host, VulnID: "CVE-2026-7", State: state, Note: note}
	if state == store.AssessNotAffected {
		in.Justification = "component_not_present"
	}
	if _, err := e.st.AssessScoped(context.Background(), store.AllScope, "admin@x", in); err != nil {
		e.t.Fatal(err)
	}
}

func TestAssessmentChatRoutedPerTenant(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	e.scanAll(l)
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		e.assess(h, store.AssessNotAffected, "no public repos")
	}
	l.Tick(context.Background())
	if got := joined(e.a); !strings.Contains(got, " on a1 ") || strings.Contains(got, "b1") || strings.Contains(got, "none1") || strings.Contains(got, "amb1") {
		t.Errorf("tenant acme got %q", got)
	}
	if got := joined(e.b); !strings.Contains(got, " on b1 ") || strings.Contains(got, "a1") || strings.Contains(got, "none1") || strings.Contains(got, "amb1") {
		t.Errorf("tenant beta got %q", got)
	}
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 {
		t.Errorf("tenant counts a=%d b=%d", len(e.a.msgs), len(e.b.msgs))
	}
	// the global targets get everything; the unassigned and ambiguous hosts only go there
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		if !strings.Contains(joined(e.global), " on "+h+" ") {
			t.Errorf("global target missed %s: %q", h, joined(e.global))
		}
	}
	if len(e.global.msgs) != 4 {
		t.Errorf("global=%d", len(e.global.msgs))
	}
	// nothing is sent twice
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 || len(e.global.msgs) != 4 {
		t.Errorf("resent: a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
}

func TestAssessmentChatWithoutTenantTargets(t *testing.T) {
	// a single-tenant install: the global targets behave as before
	e := newTenantEnv(t)
	l := e.loop(true, false)
	e.scanAll(l)
	e.assess("a1", store.AssessAffected, "")
	l.Tick(context.Background())
	if len(e.global.msgs) != 1 || len(e.a.msgs) != 0 || len(e.b.msgs) != 0 {
		t.Errorf("global=%d a=%d b=%d", len(e.global.msgs), len(e.a.msgs), len(e.b.msgs))
	}
	// a tenant target without a global one gets only its own host
	e2 := newTenantEnv(t)
	l2 := e2.loop(false, true)
	e2.scanAll(l2)
	e2.assess("none1", store.AssessAffected, "")
	l2.Tick(context.Background())
	if len(e2.a.msgs)+len(e2.b.msgs)+len(e2.global.msgs) != 0 {
		t.Error("an unassigned host's assessment reached a tenant target")
	}
}

func TestAssessmentChatText(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, false)
	e.scanAll(l)
	if _, err := e.st.SetFactScoped(context.Background(), store.AllScope, "admin@x", "a1", "gitlab.public_repos", "SECRET-VALUE", 30); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("n", 300)
	in := store.AssessInput{Host: "a1", VulnID: "CVE-2026-7", State: store.AssessNotAffected, Justification: "component_not_present", Note: long, ReliesOn: []string{"gitlab.public_repos"}}
	if _, err := e.st.AssessScoped(context.Background(), store.AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	l.Tick(context.Background())
	if len(e.global.msgs) != 1 {
		t.Fatalf("messages: %d", len(e.global.msgs))
	}
	m := e.global.msgs[0]
	for _, want := range []string{"CVE-2026-7", "a1", "not_affected"} {
		if !strings.Contains(m.Title, want) {
			t.Errorf("title %q lacks %q", m.Title, want)
		}
	}
	for _, want := range []string{"component_not_present", "admin@x", "Note: " + strings.Repeat("n", 100)} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text %q lacks %q", m.Text, want)
		}
	}
	if strings.Contains(m.Text, long) || strings.Contains(m.Text, "SECRET-VALUE") || strings.Contains(m.Title, "SECRET-VALUE") {
		t.Errorf("text carries the whole note or a fact value: %q", m.Text)
	}
	if want := "https://pw.example/hosts/a1/assess?cve=CVE-2026-7"; m.Link != want {
		t.Errorf("link %q, want %q", m.Link, want)
	}
}

func TestAssessmentReopenAlertGoesToTheTenant(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	e.scanAll(l)
	ctx := context.Background()
	if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin@x", "a1", "gitlab.public_repos", "false", 30); err != nil {
		t.Fatal(err)
	}
	in := store.AssessInput{Host: "a1", VulnID: "CVE-2026-7", State: store.AssessNotAffected, Justification: "component_not_present", Note: "n", ReliesOn: []string{"gitlab.public_repos"}}
	if _, err := e.st.AssessScoped(ctx, store.AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	before := len(e.a.msgs)
	if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin@x", "a1", "gitlab.public_repos", "true", 30); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	if len(e.a.msgs) != before+1 || len(e.global.msgs) != before+1 || len(e.b.msgs) != 0 {
		t.Fatalf("a=%d (was %d) global=%d b=%d", len(e.a.msgs), before, len(e.global.msgs), len(e.b.msgs))
	}
	m := e.a.msgs[len(e.a.msgs)-1]
	if !strings.Contains(m.Title, "reopened") || !strings.Contains(m.Text, "fact gitlab.public_repos changed") || strings.Contains(m.Text, "true") {
		t.Errorf("reopen message: %q / %q", m.Title, m.Text)
	}
	// expiry through the sweep sends one as well
	if _, err := e.st.AssessScoped(ctx, store.AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	n := len(e.a.msgs)
	e.st.SetClock(func() time.Time { return time.Now().Add(31 * 24 * time.Hour) })
	if _, err := e.st.SweepAssessments(ctx); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	if len(e.a.msgs) != n+1 || !strings.Contains(e.a.msgs[n].Text, "expired") {
		t.Errorf("expiry alert: %d messages, want %d", len(e.a.msgs), n+1)
	}
}

func TestAssessmentChatBackoffPerTargetAndRestart(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	e.scanAll(l)
	e.a.err = context.DeadlineExceeded
	e.assess("a1", store.AssessAffected, "x")
	e.assess("b1", store.AssessAffected, "x")
	l.Tick(context.Background())
	if len(e.b.msgs) != 1 || len(e.global.msgs) != 2 {
		t.Errorf("healthy targets delayed: b=%d global=%d", len(e.b.msgs), len(e.global.msgs))
	}
	fails, next, err := e.st.NotifyBackoff(context.Background(), "rocketchat:acme")
	if err != nil || fails == 0 || next.IsZero() {
		t.Fatalf("backoff of the failing target: %d %v %v", fails, next, err)
	}
	// no hot loop: before the retry time nothing is attempted
	n := e.a.n
	l.Tick(context.Background())
	if e.a.n != n {
		t.Error("retried before the backoff ended")
	}
	// after it, and after a restart, the message is delivered once
	e.a.err = nil
	e.clock = e.clock.Add(time.Hour)
	l2 := e.loop(true, true)
	l2.Tick(context.Background())
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 || len(e.global.msgs) != 2 {
		t.Errorf("after recovery a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
	if f, _, _ := e.st.NotifyBackoff(context.Background(), "rocketchat:acme"); f != 0 {
		t.Errorf("backoff not cleared: %d", f)
	}
}

func TestAssessmentChatNewTargetDoesNotReplayHistory(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, false)
	e.scanAll(l)
	e.assess("a1", store.AssessAffected, "old")
	l.Tick(context.Background())
	// a tenant target added later starts at the end of the history
	l2 := e.loop(true, true)
	l2.Tick(context.Background())
	if len(e.a.msgs) != 0 {
		t.Errorf("history replayed into a new target: %d", len(e.a.msgs))
	}
	e.assess("a1", store.AssessInvestigating, "new")
	l2.Tick(context.Background())
	if len(e.a.msgs) != 1 {
		t.Errorf("new event not delivered: %d", len(e.a.msgs))
	}
}

func TestAssessmentChatHostMovedFollowsAssignmentAndStaleIsSkipped(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	e.scanAll(l)
	e.assess("a1", store.AssessAffected, "x")
	// the refresh moves a1 to beta before the loop looks at the event
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "beta"}, {Name: "b1", ZabbixID: "2", TenantID: "beta"},
		{Name: "none1", ZabbixID: "3"}, {Name: "amb1", ZabbixID: "4", Ambiguous: true}})
	if err != nil {
		t.Fatal(err)
	}
	l.Tick(context.Background())
	if len(e.a.msgs) != 0 || len(e.b.msgs) != 1 {
		t.Errorf("a=%d b=%d", len(e.a.msgs), len(e.b.msgs))
	}
	// events older than the max age are skipped, not announced
	e.assess("b1", store.AssessAffected, "x")
	e.clock = e.clock.Add(48 * time.Hour)
	l.Tick(context.Background())
	if len(e.b.msgs) != 1 || len(e.global.msgs) != 1 {
		t.Errorf("stale event announced: b=%d global=%d", len(e.b.msgs), len(e.global.msgs))
	}
}

// A target whose assessment messages keep failing escalates its backoff even
// when no proposal events are pending (the proposal stream must not reset it).
func TestAssessmentChatBackoffEscalates(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	e.scanAll(l)
	l.Tick(context.Background()) // drain proposal events
	e.a.err = context.DeadlineExceeded
	e.assess("a1", store.AssessAffected, "x")
	prev := 0
	for i := 0; i < 3; i++ {
		e.clock = e.clock.Add(time.Hour)
		l.Tick(context.Background())
		fails, _, err := e.st.NotifyBackoff(context.Background(), "rocketchat:acme")
		if err != nil || fails <= prev {
			t.Fatalf("round %d: fails=%d (previous %d), err %v: backoff was reset", i, fails, prev, err)
		}
		prev = fails
	}
}
