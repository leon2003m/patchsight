package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// assessEnv: tenant a (a1), tenant b (b1), a host with no tenant (n1). Every host
// has CVE-1 in package p; a1 also has CVE-2.
func assessEnv(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s := open(t)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "1", TenantID: "a"},
		{Name: "b1", ZabbixID: "2", TenantID: "b"},
		{Name: "n1", ZabbixID: "3"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a1", "b1", "n1"} {
		fs := []Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t1"}}
		if h == "a1" {
			fs = append(fs, Finding{Pkg: "q", Installed: "1", VulnID: "CVE-2", Severity: "CRITICAL", Status: "affected", Title: "t2"})
		}
		if err := s.SaveScan(ctx, h, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func notAffected(host, cve string) AssessInput {
	return AssessInput{Host: host, VulnID: cve, State: AssessNotAffected, Justification: "component_not_present", Note: "gitlab has no public repos"}
}

func openCount(t *testing.T, s *Store, sc Scope, host string) (open, assessed int) {
	t.Helper()
	l, err := s.ListFindingsFilteredScoped(context.Background(), sc, FindingFilter{Host: host}, 100)
	if err != nil {
		t.Fatal(err)
	}
	return l.Total, len(l.Assessed)
}

func TestAssessValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	long := strings.Repeat("x", MaxNoteRunes+1)
	naBase := AssessInput{Host: "a1", VulnID: "CVE-1", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}
	with := func(f func(*AssessInput)) AssessInput { in := naBase; f(&in); return in }
	bad := map[string]AssessInput{
		"unknown state":            {Host: "a1", VulnID: "CVE-1", State: "fixed"},
		"empty state":              {Host: "a1", VulnID: "CVE-1"},
		"not_affected no justif":   with(func(i *AssessInput) { i.Justification = "" }),
		"not_affected bad justif":  with(func(i *AssessInput) { i.Justification = "because" }),
		"not_affected no note":     with(func(i *AssessInput) { i.Note = "" }),
		"not_affected blank note":  with(func(i *AssessInput) { i.Note = " \n\t " }),
		"note too long":            {Host: "a1", VulnID: "CVE-1", State: AssessAffected, Note: long},
		"note control char":        {Host: "a1", VulnID: "CVE-1", State: AssessAffected, Note: "a\x00b"},
		"justif on affected":       {Host: "a1", VulnID: "CVE-1", State: AssessAffected, Justification: "component_not_present"},
		"no host":                  {VulnID: "CVE-1", State: AssessAffected},
		"no cve":                   {Host: "a1", State: AssessAffected},
		"expiry too long":          with(func(i *AssessInput) { i.ExpiryDays = 366 }),
		"expiry negative":          with(func(i *AssessInput) { i.ExpiryDays = -1 }),
		"expiry overflowing":       with(func(i *AssessInput) { i.ExpiryDays = 106752 }),
		"fact key upper":           {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{"Gitlab", "v"}}},
		"fact key space":           {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{"a b", "v"}}},
		"fact key long":            {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{strings.Repeat("a", 65), "v"}}},
		"fact key starts with dot": {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{".a", "v"}}},
		"fact value empty":         {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{"k", "  "}}},
		"fact value long":          {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: []FactInput{{"k", strings.Repeat("v", MaxFactValueRunes+1)}}},
		"relies on bad key":        {Host: "a1", VulnID: "CVE-1", State: AssessAffected, ReliesOn: []string{"BAD"}},
		"relies on missing fact":   {Host: "a1", VulnID: "CVE-1", State: AssessAffected, ReliesOn: []string{"nope"}},
		"cve with control":         {Host: "a1", VulnID: "CVE-1\x01", State: AssessAffected},
		"too many facts":           {Host: "a1", VulnID: "CVE-1", State: AssessAffected, NewFacts: manyFacts(MaxFactsPerAssessment + 1)},
	}
	for name, in := range bad {
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if n := tableRows(t, s, "assessments"); n != 0 {
		t.Errorf("invalid input wrote %d rows", n)
	}
	if n := tableRows(t, s, "host_facts"); n != 0 {
		t.Errorf("invalid input wrote %d facts", n)
	}
	// boundaries that are fine
	ok := []AssessInput{
		{Host: "a1", VulnID: "CVE-1", State: AssessAffected},
		{Host: "a1", VulnID: "CVE-1", State: AssessInvestigating, Note: strings.Repeat("ü", MaxNoteRunes)},
		{Host: "a1", VulnID: "CVE-1", State: AssessNotAffected, Justification: "inline_mitigations_already_exist", Note: "n", ExpiryDays: 365},
		{Host: "a1", VulnID: "CVE-1", State: AssessNotAffected, Justification: "vulnerable_code_not_present", Note: "n", ExpiryDays: 1,
			NewFacts: []FactInput{{"a", strings.Repeat("v", MaxFactValueRunes)}, {"a0._-" + strings.Repeat("b", 58), "x"}}},
	}
	for i, in := range ok {
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
			t.Errorf("ok[%d]: %v", i, err)
		}
	}
}

func manyFacts(n int) []FactInput {
	var out []FactInput
	for i := 0; i < n; i++ {
		out = append(out, FactInput{"k" + string(rune('a'+i)), "v"})
	}
	return out
}

func tableRows(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAssessStateMachineAndEffect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
		t.Fatalf("before: open %d assessed %d", o, a)
	}
	// under_investigation and affected never lower anything
	for _, st := range []string{AssessInvestigating, AssessAffected} {
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "a1", VulnID: "CVE-1", State: st}); err != nil {
			t.Fatal(err)
		}
		if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
			t.Fatalf("%s: open %d assessed %d", st, o, a)
		}
	}
	// not_affected lowers exactly that CVE on exactly that host
	as, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !as.Active || as.ExpiresAt == "" {
		t.Errorf("assessment %+v", as)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 1 || a != 1 {
		t.Fatalf("not_affected: open %d assessed %d", o, a)
	}
	if o, a := openCount(t, s, AllScope, "b1"); o != 1 || a != 0 {
		t.Fatalf("other host changed: open %d assessed %d", o, a)
	}
	// every count follows: host list, status, combined list
	hs, _ := s.ListHostsScoped(ctx, AllScope)
	for _, h := range hs {
		if h.VulnTotal != 1 { // a1: CVE-2 only; the others: CVE-1
			t.Errorf("%s VulnTotal %d, want 1", h.Name, h.VulnTotal)
		}
	}
	st, err := s.HostStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range st {
		wantCrit, wantHigh, wantNA := 0, 1, 0
		if h.Name == "a1" {
			wantCrit, wantHigh, wantNA = 1, 0, 1
		}
		if h.Findings == nil || h.Findings.Critical != wantCrit || h.Findings.High != wantHigh || h.NotAffected != wantNA {
			t.Errorf("status %s: %+v not_affected %d", h.Name, h.Findings, h.NotAffected)
		}
	}
	l, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "a1"}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if l.Total != 1 || len(l.Assessed) != 1 || l.Assessed[0].VulnID != "CVE-1" || l.Assessed[0].Assessment == nil {
		t.Errorf("combined: total %d assessed %+v", l.Total, l.Assessed)
	}
	var tiers int
	for _, c := range l.Counts {
		tiers += c.Host
	}
	if tiers != 1 {
		t.Errorf("tier counts include the assessed finding: %v", l.Counts)
	}
	// a later human decision wins; history is append-only
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "a1", VulnID: "CVE-1", State: AssessAffected, Note: "re-checked"}); err != nil {
		t.Fatal(err)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
		t.Errorf("after reassessing as affected: open %d assessed %d", o, a)
	}
	v, ok, err := s.AssessmentViewScoped(ctx, AllScope, "a1", "CVE-1")
	if err != nil || !ok {
		t.Fatalf("view: %v %v", ok, err)
	}
	if len(v.History) != 4 || v.Current.State != AssessAffected || v.History[3].State != AssessInvestigating {
		t.Errorf("history: %+v", v.History)
	}
	if tableRows(t, s, "assessments") != 4 {
		t.Error("history is not append-only")
	}
	// a finding that is gone has no page
	if _, ok, _ := s.AssessmentViewScoped(ctx, AllScope, "a1", "CVE-99"); ok {
		t.Error("view of a CVE that is not a finding")
	}
}

func TestAssessScopedWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	a := TenantScope("a")
	if _, err := s.AssessScoped(ctx, a, "a-admin@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatalf("own host: %v", err)
	}
	for _, host := range []string{"b1", "n1"} {
		if _, err := s.AssessScoped(ctx, a, "a-admin@x", notAffected(host, "CVE-1")); !errors.Is(err, ErrHostNotVisible) {
			t.Errorf("tenant a on %s: %v, want ErrHostNotVisible", host, err)
		}
	}
	for name, sc := range map[string]Scope{"empty": {}, "tenant none": TenantScope(), "unknown tenant": TenantScope("zz")} {
		if _, err := s.AssessScoped(ctx, sc, "x", notAffected("a1", "CVE-1")); !errors.Is(err, ErrHostNotVisible) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a CVE the host does not have
	if _, err := s.AssessScoped(ctx, a, "a-admin@x", notAffected("a1", "CVE-9")); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("missing cve: %v", err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected("b1", "CVE-2")); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("cve of another host: %v", err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected("no-such-host", "CVE-1")); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("unknown host: %v", err)
	}
	// global admin reaches every host, the unassigned one included
	for _, host := range []string{"a1", "b1", "n1"} {
		if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected(host, "CVE-1")); err != nil {
			t.Errorf("global on %s: %v", host, err)
		}
	}
	// reads: tenant a sees nothing of the others
	if _, ok, _ := s.AssessmentViewScoped(ctx, a, "b1", "CVE-1"); ok {
		t.Error("tenant a reads b1")
	}
	if _, ok, _ := s.AssessmentViewScoped(ctx, a, "n1", "CVE-1"); ok {
		t.Error("tenant a reads the unassigned host")
	}
	if as, err := s.ListAssessedScoped(ctx, a, "b1"); err != nil || len(as) != 0 {
		t.Errorf("tenant a ListAssessed b1: %v %v", as, err)
	}
	if o, assd := openCount(t, s, a, ""); o != 1 || assd != 1 {
		t.Errorf("tenant a totals: open %d assessed %d", o, assd)
	}
	// the other hosts' facts are invisible too
	if _, err := s.SetFactScoped(ctx, AllScope, "g@x", "b1", "k", "v", 0); err != nil {
		t.Fatal(err)
	}
	if fs, _ := s.HostFactsScoped(ctx, a, "b1"); len(fs) != 0 {
		t.Errorf("tenant a reads b1 facts: %v", fs)
	}
	if _, err := s.SetFactScoped(ctx, a, "a@x", "b1", "k", "w", 0); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("tenant a sets a fact on b1: %v", err)
	}
	if err := s.RevokeFactScoped(ctx, a, "a@x", "b1", "k"); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("tenant a revokes a fact on b1: %v", err)
	}
	if fs, _ := s.HostFactsScoped(ctx, AllScope, "b1"); len(fs) != 1 || fs[0].Value != "v" {
		t.Errorf("b1 fact changed: %v", fs)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "g@x", "no-such-host", "k", "v", 0); !errors.Is(err, ErrHostNotVisible) {
		t.Errorf("fact on unknown host: %v", err)
	}
	if err := s.RevokeFactScoped(ctx, a, "a@x", "a1", "nope"); !errors.Is(err, ErrFactNotFound) {
		t.Errorf("revoke missing: %v", err)
	}
}

func TestAssessmentExpiryCountsAsOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	in := notAffected("a1", "CVE-1")
	in.ExpiryDays = 10
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 1 || a != 1 {
		t.Fatalf("fresh: %d %d", o, a)
	}
	now = now.Add(10*24*time.Hour - time.Second)
	if o, a := openCount(t, s, AllScope, "a1"); o != 1 || a != 1 {
		t.Fatalf("one second before expiry: %d %d", o, a)
	}
	now = now.Add(time.Second)
	if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
		t.Fatalf("at expiry: open %d assessed %d", o, a)
	}
	hs, _ := s.ListHostsScoped(ctx, AllScope)
	for _, h := range hs {
		if h.Name == "a1" && h.VulnTotal != 2 {
			t.Errorf("host list after expiry: %d", h.VulnTotal)
		}
	}
	st, _ := s.HostStatus(ctx)
	for _, h := range st {
		if h.Name == "a1" && (h.Findings.Critical != 1 || h.Findings.High != 1 || h.NotAffected != 0) {
			t.Errorf("status after expiry: %+v %d", h.Findings, h.NotAffected)
		}
	}
	l, _ := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "a1"}}, 100)
	var exp *Assessment
	for _, f := range l.Findings {
		if f.VulnID == "CVE-1" {
			exp = f.Assessment
		}
	}
	if l.Total != 2 || len(l.Assessed) != 0 || exp == nil || !exp.Expired || exp.Active {
		t.Errorf("list after expiry: total %d assessed %d assessment %+v", l.Total, len(l.Assessed), exp)
	}
	// default expiry from the config, 365 days at most
	s.SetAssessmentDefaultExpiry(30 * 24 * time.Hour)
	a, err := s.AssessScoped(ctx, AllScope, "admin@x", notAffected("a1", "CVE-1"))
	if err != nil || a.ExpiresAt != now.Add(30*24*time.Hour).Format(expiryLayout) {
		t.Errorf("default expiry: %+v %v", a, err)
	}
	s.SetAssessmentDefaultExpiry(400 * 24 * time.Hour) // ignored
	if s.AssessmentDefaultExpiry() != 30*24*time.Hour {
		t.Error("expiry above the maximum was accepted")
	}
}

func factAssessment(host, cve string, keys ...string) AssessInput {
	in := notAffected(host, cve)
	in.ReliesOn = keys
	return in
}

func current(t *testing.T, s *Store, host, cve string) Assessment {
	t.Helper()
	v, ok, err := s.AssessmentViewScoped(context.Background(), AllScope, host, cve)
	if err != nil || !ok || v.Current == nil {
		t.Fatalf("view %s %s: %v %v", host, cve, ok, err)
	}
	return *v.Current
}

func TestReopenOnFactChangeRevokeAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	for _, f := range [][2]string{{"gitlab.public_repos", "false"}, {"other", "x"}} {
		if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", f[0], f[1], 30); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", factAssessment("a1", "CVE-1", "gitlab.public_repos")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", factAssessment("a1", "CVE-2", "other")); err != nil {
		t.Fatal(err)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 0 || a != 2 {
		t.Fatalf("setup: open %d assessed %d", o, a)
	}
	events := func() int { return tableRows(t, s, "assessment_events") }
	before := events()

	// the same value again: renewed, nothing reopens
	if changed, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "gitlab.public_repos", "false", 60); err != nil || changed {
		t.Fatalf("same value: changed=%v %v", changed, err)
	}
	if o, _ := openCount(t, s, AllScope, "a1"); o != 0 || events() != before {
		t.Fatalf("same value reopened something: open %d events %d", o, events()-before)
	}

	// a changed value reopens exactly the assessments that rely on it
	if changed, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "gitlab.public_repos", "true", 30); err != nil || !changed {
		t.Fatalf("change: changed=%v %v", changed, err)
	}
	c1 := current(t, s, "a1", "CVE-1")
	if c1.State != AssessInvestigating || c1.Source != SourceSystem || c1.Actor != SystemActor || c1.Reason != "fact gitlab.public_repos changed" {
		t.Errorf("reopened: %+v", c1)
	}
	if current(t, s, "a1", "CVE-2").State != AssessNotAffected {
		t.Error("an assessment that does not rely on the fact was reopened")
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 1 || a != 1 {
		t.Errorf("after change: open %d assessed %d", o, a)
	}
	if events()-before != 1 {
		t.Errorf("events after change: %d", events()-before)
	}
	// an already reopened assessment is not reopened again
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "gitlab.public_repos", "false", 30); err != nil {
		t.Fatal(err)
	}
	if events()-before != 1 {
		t.Errorf("reopened twice: %d events", events()-before)
	}

	// revoke
	if err := s.RevokeFactScoped(ctx, AllScope, "admin@x", "a1", "other"); err != nil {
		t.Fatal(err)
	}
	c2 := current(t, s, "a1", "CVE-2")
	if c2.State != AssessInvestigating || c2.Reason != "fact other revoked" {
		t.Errorf("revoke: %+v", c2)
	}
	if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
		t.Errorf("after revoke: open %d assessed %d", o, a)
	}

	// expiry, through the sweep
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", factAssessment("a1", "CVE-1", "gitlab.public_repos")); err != nil {
		t.Fatal(err)
	}
	ev := events()
	if n, err := s.SweepAssessments(ctx); err != nil || n != 0 {
		t.Fatalf("early sweep: %d %v", n, err)
	}
	now = now.Add(31 * 24 * time.Hour) // the fact (30 days) expired; the assessment (90) has not
	if n, err := s.SweepAssessments(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	c3 := current(t, s, "a1", "CVE-1")
	if c3.State != AssessInvestigating || c3.Reason != "fact gitlab.public_repos expired" {
		t.Errorf("expiry: %+v", c3)
	}
	if fs, _ := s.HostFactsScoped(ctx, AllScope, "a1"); len(fs) != 0 {
		t.Errorf("expired fact still there: %v", fs)
	}
	if events()-ev != 1 {
		t.Errorf("events after sweep: %d", events()-ev)
	}
	if n, err := s.SweepAssessments(ctx); err != nil || n != 0 {
		t.Errorf("second sweep: %d %v", n, err)
	}
	// relying on an expired or missing fact is refused
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", factAssessment("a1", "CVE-1", "gitlab.public_repos")); !errors.Is(err, ErrInvalid) {
		t.Errorf("relies on a swept fact: %v", err)
	}
}

func TestAssessWithNewFactChangeSkipsOwnCVE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	in := notAffected("a1", "CVE-1")
	in.NewFacts = []FactInput{{"k", "v1"}}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	in2 := notAffected("a1", "CVE-2")
	in2.ReliesOn = []string{"k"}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in2); err != nil {
		t.Fatal(err)
	}
	// reassessing CVE-1 with a changed fact: CVE-2 reopens, CVE-1 gets the new row, not a reopen
	in.NewFacts = []FactInput{{"k", "v2"}}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	if c := current(t, s, "a1", "CVE-1"); c.State != AssessNotAffected || c.Source != SourceHuman {
		t.Errorf("CVE-1: %+v", c)
	}
	if c := current(t, s, "a1", "CVE-2"); c.State != AssessInvestigating {
		t.Errorf("CVE-2: %+v", c)
	}
}

func TestAssessAuditTenantTagAndChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	if _, err := s.AssessScoped(ctx, TenantScope("a"), "a@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected("n1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "g@x", "b1", "k", "v", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeFactScoped(ctx, AllScope, "g@x", "b1", "k"); err != nil {
		t.Fatal(err)
	}
	es, err := s.AuditList(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"a1": " tenant=a", "n1": " tenant=none", "b1": " tenant=b"}
	seen := map[string]int{}
	for _, e := range es {
		switch e.Action {
		case "assess", "fact_set", "fact_revoke":
			seen[e.Action]++
			if !strings.HasSuffix(e.Params, want[e.Target]) {
				t.Errorf("%s of %s: params %q lack the tenant tag", e.Action, e.Target, e.Params)
			}
		}
	}
	if seen["assess"] != 2 || seen["fact_set"] != 1 || seen["fact_revoke"] != 1 {
		t.Errorf("audit entries: %v", seen)
	}
	if err := s.Verify(ctx); err != nil {
		t.Errorf("chain: %v", err)
	}
	// a refused write leaves no audit entry, no event and no row
	n := len(es)
	if _, err := s.AssessScoped(ctx, TenantScope("a"), "a@x", notAffected("b1", "CVE-1")); !errors.Is(err, ErrHostNotVisible) {
		t.Fatal(err)
	}
	es2, _ := s.AuditList(ctx, 50)
	if len(es2) != n || tableRows(t, s, "assessments") != 2 {
		t.Error("a refused write left traces")
	}
}

func TestAssessmentEventsAndCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	// a new target starts at the end of the history
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	cur, err := s.AssessmentCursor(ctx, "matrix")
	if err != nil || cur != 1 {
		t.Fatalf("first cursor: %d %v", cur, err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", AssessInput{Host: "b1", VulnID: "CVE-1", State: AssessAffected, Note: "yes"}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.AssessmentEventsAfter(ctx, cur, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("events: %v %v", evs, err)
	}
	e := evs[0]
	if e.Kind != "assessed" || e.Host != "b1" || e.VulnID != "CVE-1" || e.State != AssessAffected || e.Actor != "g@x" || e.Note != "yes" {
		t.Errorf("event %+v", e)
	}
	if err := s.AdvanceAssessmentCursor(ctx, "matrix", e.EventID); err != nil {
		t.Fatal(err)
	}
	if err := s.AdvanceAssessmentCursor(ctx, "matrix", 1); err != nil { // never backwards
		t.Fatal(err)
	}
	if c, _ := s.AssessmentCursor(ctx, "matrix"); c != e.EventID {
		t.Errorf("cursor %d", c)
	}
}

func TestSweepDropsOldEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	if _, err := s.AssessScoped(ctx, AllScope, "g@x", notAffected("a1", "CVE-1")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(eventKeep + time.Hour)
	if _, err := s.SweepAssessments(ctx); err != nil {
		t.Fatal(err)
	}
	if n := tableRows(t, s, "assessment_events"); n != 0 {
		t.Errorf("old events kept: %d", n)
	}
}

// A fact without an expiry is valid until revoked: no sweep, a current match, a valid "relies on".
func TestFactNeverExpires(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	if _, err := s.SetFactScoped(ctx, AllScope, "admin@x", "a1", "gitlab.public_repos", "false", FactNeverExpires); err != nil {
		t.Fatal(err)
	}
	fs, _ := s.HostFactsScoped(ctx, AllScope, "a1")
	if len(fs) != 1 || fs[0].ExpiresAt != "" {
		t.Fatalf("facts: %+v", fs)
	}
	now = now.Add(5 * 365 * 24 * time.Hour)
	if n, err := s.SweepAssessments(ctx); err != nil || n != 0 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if fs, _ = s.HostFactsScoped(ctx, AllScope, "a1"); len(fs) != 1 {
		t.Fatal("the sweep removed the fact")
	}
	m := MatchPreconditions([]Precondition{{Fact: "gitlab.public_repos", Safe: "false"}}, fs, s.nowStr())
	if !m.Probable() {
		t.Errorf("match: %+v", m)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", factAssessment("a1", "CVE-1", "gitlab.public_repos")); err != nil {
		t.Errorf("relies on a fact without expiry: %v", err)
	}
}

func TestValidateKnownFactValue(t *testing.T) {
	t.Parallel()
	if v, err := ValidateKnownFactValue("gitlab.public_repos", " TRUE "); err != nil || v != "true" {
		t.Errorf("%q %v", v, err)
	}
	if _, err := ValidateKnownFactValue("gitlab.public_repos", "maybe"); !errors.Is(err, ErrInvalid) {
		t.Errorf("maybe: %v", err)
	}
	if v, err := ValidateKnownFactValue("custom.key", "Whatever"); err != nil || v != "Whatever" {
		t.Errorf("custom: %q %v", v, err)
	}
	seen := map[string]bool{}
	for _, k := range KnownFacts {
		if !factKeyRe.MatchString(k.Key) || k.Label == "" || k.Group == "" || seen[k.Key] {
			t.Errorf("bad known fact %+v", k)
		}
		seen[k.Key] = true
	}
	// stored keys keep their name
	for _, k := range []string{"gitlab.public_repos", "host.internet_reachable", "ssh.present"} {
		if !seen[k] {
			t.Errorf("known key %s was removed or renamed", k)
		}
	}
	gs := KnownFactGroups()
	if len(gs) != 3 || gs[0].Name != "Exposure" || gs[1].Name != "Access" || gs[2].Name != "Applications" {
		t.Errorf("groups: %+v", gs)
	}
	if v := KnownFactValues(); len(v) != 2 || v[0] != (FactValue{"true", "Yes"}) || v[1] != (FactValue{"false", "No"}) {
		t.Errorf("values: %+v", v)
	}
}
