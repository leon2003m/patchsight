package proposalnotify

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

type tenantEnv struct {
	t      *testing.T
	st     *store.Store
	clock  time.Time
	global *fakeSender
	a, b   *fakeSender
}

func newTenantEnv(t *testing.T) *tenantEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hosts := []store.HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "acme"},
		{Name: "b1", ZabbixID: "2", TenantID: "beta"},
		{Name: "none1", ZabbixID: "3"},
		{Name: "amb1", ZabbixID: "4", Ambiguous: true},
	}
	if err := st.ReplaceSnapshot(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	return &tenantEnv{t: t, st: st, clock: time.Now(), global: &fakeSender{}, a: &fakeSender{}, b: &fakeSender{}}
}

func (e *tenantEnv) loop(global, tenants bool) *Loop {
	var ts []Target
	if global {
		ts = append(ts, Target{Name: "matrix", Sender: e.global})
	}
	if tenants {
		ts = append(ts, Target{Name: "rocketchat:acme", Tenant: "acme", Sender: e.a},
			Target{Name: "matrix:beta", Tenant: "beta", Sender: e.b})
	}
	return &Loop{Store: e.st, Targets: ts, PublicURL: "https://pw.example",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return e.clock }}
}

func (e *tenantEnv) open(host string, vuln ...string) {
	id := "CVE-2026-1"
	if len(vuln) > 0 {
		id = vuln[0]
	}
	e.t.Helper()
	ctx := context.Background()
	f := store.Finding{Pkg: "bash", Installed: "5", VulnID: id, Severity: "HIGH", FixedVersion: "6", Status: "affected", Title: "bash: bad"}
	if err := e.st.SaveScan(ctx, host, "h", "db", []store.Finding{f}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, host, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		e.t.Fatal(err)
	}
}

func joined(f *fakeSender) string {
	var s []string
	for _, m := range f.msgs {
		s = append(s, m.Title)
	}
	return strings.Join(s, "|")
}

func TestTenantRouting(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	l.Tick(context.Background()) // first sight of every target: cursors start at the end
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		e.open(h)
	}
	l.Tick(context.Background())

	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		if !strings.Contains(joined(e.global), " for "+h+":") {
			t.Errorf("global target missed %s: %q", h, joined(e.global))
		}
	}
	if got := joined(e.a); !strings.Contains(got, "for a1:") || strings.Contains(got, "b1") || strings.Contains(got, "none1") || strings.Contains(got, "amb1") {
		t.Errorf("tenant acme got %q", got)
	}
	if got := joined(e.b); !strings.Contains(got, "for b1:") || strings.Contains(got, "a1") || strings.Contains(got, "none1") || strings.Contains(got, "amb1") {
		t.Errorf("tenant beta got %q", got)
	}
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 || len(e.global.msgs) != 4 {
		t.Errorf("counts a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
}

func TestTenantTargetsWithoutGlobal(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(false, true)
	l.Tick(context.Background())
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		e.open(h)
	}
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 || len(e.b.msgs) != 1 || len(e.global.msgs) != 0 {
		t.Errorf("counts a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
}

func TestHostMovedToOtherTenantFollowsTheAssignment(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	l.Tick(context.Background())
	e.open("a1")
	// refresh reassigns a1 to beta before the loop looks at the event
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
}

func TestTenantTargetStateIsPerNameAndSurvivesRestart(t *testing.T) {
	e := newTenantEnv(t)
	l := e.loop(true, true)
	l.Tick(context.Background())
	e.open("a1")
	l.Tick(context.Background())
	if len(e.a.msgs) != 1 {
		t.Fatalf("a=%d", len(e.a.msgs))
	}
	// restart: same database, new loop; nothing is resent to any target
	l2 := e.loop(true, true)
	l2.Tick(context.Background())
	if len(e.a.msgs) != 1 || len(e.global.msgs) != 1 || len(e.b.msgs) != 0 {
		t.Errorf("restart resent: a=%d b=%d global=%d", len(e.a.msgs), len(e.b.msgs), len(e.global.msgs))
	}
	// a failing tenant target backs off by its own name and persists it; others are not delayed
	e.a.err = context.DeadlineExceeded
	e.open("b1")
	e.approve("a1")
	l3 := e.loop(true, true)
	l3.Tick(context.Background())
	fails, next, err := e.st.NotifyBackoff(context.Background(), "rocketchat:acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.b.msgs) != 1 {
		t.Errorf("healthy tenant target delayed: b=%d", len(e.b.msgs))
	}
	if fails == 0 || next.IsZero() {
		t.Errorf("backoff not stored for acme: %d %v", fails, next)
	}
	if f, _, _ := e.st.NotifyBackoff(context.Background(), "matrix:beta"); f != 0 {
		t.Errorf("backoff leaked to beta: %d", f)
	}
}

func TestSingleTenantLoopUnchanged(t *testing.T) {
	// Targets without a tenant (as before tenants) get every event, assigned or not.
	e := newTenantEnv(t)
	l := e.loop(true, false)
	l.Tick(context.Background())
	for _, h := range []string{"a1", "b1", "none1", "amb1"} {
		e.open(h)
	}
	l.Tick(context.Background())
	if len(e.global.msgs) != 4 {
		t.Errorf("global=%d", len(e.global.msgs))
	}
}

// approve finishes a1's open proposal with a failure, which is a new event.
func (e *tenantEnv) approve(host string) {
	e.t.Helper()
	ctx := context.Background()
	ps, err := e.st.ListProposals(ctx, 20)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, p := range ps {
		if p.Host != host {
			continue
		}
		id, err := e.st.CreateProposalApproval(ctx, "admin", p.ID, p.Host, p.Template, `{}`)
		if err != nil {
			e.t.Fatal(err)
		}
		if err := e.st.FinishApproval(ctx, "system", id, "failed", 1, ""); err != nil {
			e.t.Fatal(err)
		}
		return
	}
	e.t.Fatal("no proposal for " + host)
}
