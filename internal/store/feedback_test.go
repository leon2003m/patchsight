package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// feedbackFixture: proposals on a tenant "a" host, a tenant "b" host and a host
// without tenant. Returns the proposal id per host.
func feedbackFixture(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a"},
		{Name: "b1", ZabbixID: "2", TenantID: "b"},
		{Name: "n1", ZabbixID: "3"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a1", "b1", "n1"} {
		if err := s.SaveScan(ctx, h, "h", "db", []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", FixedVersion: "2", Status: "fixed"}}); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncProposals(ctx, h, ""); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := s.ListProposals(ctx, 10)
	if err != nil || len(ps) != 3 {
		t.Fatalf("proposals %v %d", err, len(ps))
	}
	ids := map[string]int64{}
	for _, p := range ps {
		ids[p.Host] = p.ID
	}
	return ids
}

func TestFeedbackScopeAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)

	f, err := s.AddFeedbackScoped(ctx, TenantScope("a"), "agent@x", ids["a1"], VerdictWrongRank, "  should be first  ")
	if err != nil || f.ID == 0 || f.Reason != "should be first" || f.Actor != "agent@x" || f.TS == "" {
		t.Fatalf("add: %+v %v", f, err)
	}
	// other tenant, a host without tenant and a missing id: the same error
	for name, c := range map[string]struct {
		sc Scope
		id int64
	}{
		"other tenant":      {TenantScope("a"), ids["b1"]},
		"no-tenant host":    {TenantScope("a"), ids["n1"]},
		"missing id":        {AllScope, 9999},
		"empty scope":       {Scope{}, ids["a1"]},
		"zero value scope":  {TenantScope(), ids["a1"]},
		"unknown tenant id": {TenantScope("zzz"), ids["a1"]},
	} {
		if _, err := s.AddFeedbackScoped(ctx, c.sc, "agent@x", c.id, VerdictOK, ""); !errors.Is(err, ErrProposalNotFound) {
			t.Errorf("%s: err %v, want ErrProposalNotFound", name, err)
		}
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "agent@x", ids["n1"], VerdictOK, ""); err != nil {
		t.Errorf("global scope on a no-tenant host: %v", err)
	}

	bad := map[string]struct{ verdict, reason string }{
		"unknown verdict":       {"great", "x"},
		"empty verdict":         {"", "x"},
		"reason required":       {VerdictWrongRank, "  "},
		"reason required na":    {VerdictNotApplicable, ""},
		"newline":               {VerdictOK, "a\nb"},
		"tab":                   {VerdictOK, "a\tb"},
		"nul":                   {VerdictOK, "a\x00b"},
		"escape":                {VerdictOK, "a\x1b[31mb"},
		"bidi override":         {VerdictOK, "a\u202eb"},
		"line separator":        {VerdictOK, "a\u2028b"},
		"too long":              {VerdictOK, strings.Repeat("x", MaxFeedbackReasonRunes+1)},
		"too long multibyte":    {VerdictOK, strings.Repeat("ä", MaxFeedbackReasonRunes+1)},
		"invalid utf8":          {VerdictOK, "a\xffb"},
		"zero width formatting": {VerdictOK, "a\u200bb"},
	}
	for name, c := range bad {
		if _, err := s.AddFeedbackScoped(ctx, AllScope, "agent@x", ids["a1"], c.verdict, c.reason); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err %v, want ErrInvalid", name, err)
		}
	}
	// exactly the bound is fine, counted in characters not bytes
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "agent@x", ids["a1"], VerdictOK, strings.Repeat("ä", MaxFeedbackReasonRunes)); err != nil {
		t.Errorf("500 runes: %v", err)
	}
	for _, a := range []string{"", strings.Repeat("a", MaxFeedbackActorBytes+1)} {
		if _, err := s.AddFeedbackScoped(ctx, AllScope, a, ids["a1"], VerdictOK, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("actor %q: err %v", a, err)
		}
	}
}

func TestFeedbackListScopedAndCounts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	for _, h := range []string{"a1", "b1", "n1"} {
		if _, err := s.AddFeedbackScoped(ctx, AllScope, "g@x", ids[h], VerdictNotApplicable, "reason "+h); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		sc    Scope
		pid   int64
		total int
	}{
		{AllScope, 0, 3}, {TenantScope("a"), 0, 1}, {TenantScope("a", "b"), 0, 2}, {TenantScope("zzz"), 0, 0}, {Scope{}, 0, 0},
		{AllScope, ids["b1"], 1}, {TenantScope("a"), ids["b1"], 0}, {TenantScope("a"), ids["a1"], 1},
	}
	for _, c := range cases {
		fs, total, err := s.ListFeedbackScoped(ctx, c.sc, c.pid, 50, 0)
		if err != nil || total != c.total || len(fs) != c.total {
			t.Errorf("%+v pid=%d: %d/%d %v, want %d", c.sc, c.pid, len(fs), total, err, c.total)
		}
		for _, f := range fs {
			if c.sc.All == false && strings.Contains(f.Reason, "b1") && !strings.Contains(strings.Join(c.sc.Tenants, ","), "b") {
				t.Errorf("%+v sees feedback of b1", c.sc)
			}
		}
	}
	// paging, newest first
	fs, total, err := s.ListFeedbackScoped(ctx, AllScope, 0, 2, 1)
	if err != nil || total != 3 || len(fs) != 2 || fs[0].Reason != "reason b1" {
		t.Errorf("paging: %+v %d %v", fs, total, err)
	}
	cnt, err := s.FeedbackCounts(ctx)
	if err != nil || cnt[VerdictNotApplicable] != 3 || len(cnt) != 1 {
		t.Errorf("counts %v %v", cnt, err)
	}
}

func TestFeedbackChangesNothingElse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	before, evBefore, _, _ := s.GetProposalScoped(ctx, AllScope, ids["a1"])
	listBefore, _, _ := s.ListProposalsPageScoped(ctx, AllScope, "", 10, 0)
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "g@x", ids["a1"], VerdictWrongRank, "rank it first"); err != nil {
		t.Fatal(err)
	}
	after, evAfter, _, _ := s.GetProposalScoped(ctx, AllScope, ids["a1"])
	if before.State != after.State || before.UpdatedAt != after.UpdatedAt || before.Reason != after.Reason || len(evBefore) != len(evAfter) {
		t.Errorf("feedback changed the proposal: %+v -> %+v", before, after)
	}
	listAfter, _, _ := s.ListProposalsPageScoped(ctx, AllScope, "", 10, 0)
	for i := range listBefore {
		if listBefore[i].ID != listAfter[i].ID {
			t.Errorf("order changed at %d", i)
		}
	}
	var assessments int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM assessments`).Scan(&assessments); err != nil || assessments != 0 {
		t.Errorf("assessments %d %v", assessments, err)
	}
	if err := s.Verify(ctx); err != nil {
		t.Errorf("audit chain after feedback: %v", err)
	}
}

func TestFeedbackCapPerProposal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	for i := 0; i < MaxFeedbackPerProposal; i++ {
		if _, err := s.AddFeedbackScoped(ctx, AllScope, fmt.Sprintf("g%d@x", i/MaxFeedbackPerActor), ids["a1"], VerdictOK, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "fresh@x", ids["a1"], VerdictOK, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("over the cap: %v", err)
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "g@x", ids["b1"], VerdictOK, ""); err != nil {
		t.Errorf("other proposal: %v", err)
	}
}

func TestListProposalsPageScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	ps, total, err := s.ListProposalsPageScoped(ctx, AllScope, StateOpen, 2, 0)
	if err != nil || total != 3 || len(ps) != 2 || ps[0].ID != ids["n1"] || ps[1].ID != ids["b1"] {
		t.Fatalf("page 1: %v %d %v", ps, total, err)
	}
	ps, _, _ = s.ListProposalsPageScoped(ctx, AllScope, StateOpen, 2, 2)
	if len(ps) != 1 || ps[0].ID != ids["a1"] {
		t.Errorf("page 2: %v", ps)
	}
	if ps, total, _ := s.ListProposalsPageScoped(ctx, TenantScope("a"), StateOpen, 10, 0); total != 1 || len(ps) != 1 || ps[0].Host != "a1" {
		t.Errorf("tenant a: %v %d", ps, total)
	}
	if _, total, _ := s.ListProposalsPageScoped(ctx, AllScope, StateFailed, 10, 0); total != 0 {
		t.Errorf("failed: %d", total)
	}
	if _, total, _ := s.ListProposalsPageScoped(ctx, Scope{}, "", 10, 0); total != 0 {
		t.Errorf("empty scope: %d", total)
	}
}

func TestFeedbackCapPerActor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	ids := feedbackFixture(t, s)
	for i := 0; i < MaxFeedbackPerActor; i++ {
		if _, err := s.AddFeedbackScoped(ctx, AllScope, "greedy@x", ids["a1"], VerdictOK, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "greedy@x", ids["a1"], VerdictOK, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("actor over its cap: %v", err)
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "other@x", ids["a1"], VerdictOK, ""); err != nil {
		t.Errorf("another actor must still fit: %v", err)
	}
	if _, err := s.AddFeedbackScoped(ctx, AllScope, "greedy@x", ids["b1"], VerdictOK, ""); err != nil {
		t.Errorf("same actor, other proposal: %v", err)
	}
}
