package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func withDesc(t *testing.T, s *Store, host, id, desc string) {
	t.Helper()
	fs := []Finding{{Pkg: "gitlab", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "t", Description: desc}}
	if err := s.SaveScan(context.Background(), host, "h"+desc, "db", fs); err != nil {
		t.Fatal(err)
	}
}

func pc(fact string) Precondition {
	return Precondition{Fact: fact, Question: "Is " + fact + " on?", Safe: "false"}
}

func TestDescriptionStoredAndBounded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	withDesc(t, s, "a1", "CVE-1", "GitLab\x00 before\n\n 17.1 allows   RCE.\x1b")
	if d, _ := s.CVEDescription(ctx, "CVE-1"); d != "GitLab before 17.1 allows RCE." {
		t.Errorf("description %q", d)
	}
	// the store bounds it again, on a rune boundary, whatever the caller passes
	big := strings.Repeat("ä", 5000) // 2 bytes each
	withDesc(t, s, "a1", "CVE-1", big)
	d, err := s.CVEDescription(ctx, "CVE-1")
	if err != nil || len(d) > MaxDescriptionBytes || len(d) < MaxDescriptionBytes-4 || strings.ContainsRune(d, '�') {
		t.Errorf("bound: %d bytes, %v", len(d), err)
	}
	// no description keeps the stored one; findings reads never carry it
	withDesc(t, s, "a1", "CVE-1", "")
	if d2, _ := s.CVEDescription(ctx, "CVE-1"); d2 != d {
		t.Errorf("an empty description overwrote the stored one")
	}
	fs, _, _ := s.ListFindings(ctx, "a1", "", 10)
	for _, f := range fs {
		if f.Description != "" {
			t.Errorf("a read finding carries the description")
		}
	}
	if d := CleanDescription("a\xffb"); d != "a b" {
		t.Errorf("invalid UTF-8: %q", d)
	}
	// pruning: a CVE that is no finding any more loses description and result
	if err := s.SaveExtraction(ctx, "CVE-1", descHash(d), []Precondition{pc("a.b")}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a1", "b1", "n1"} {
		if err := s.SaveScan(ctx, h, "x", "db", nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PruneCVEText(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.CVEDescription(ctx, "CVE-1"); d != "" {
		t.Errorf("stale description kept")
	}
}

func TestExtractionCacheHitMissAndReextract(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	withDesc(t, s, "a1", "CVE-1", "first text")
	jobs, err := s.ExtractionCandidates(ctx, 10)
	if err != nil || len(jobs) != 1 || jobs[0].VulnID != "CVE-1" || jobs[0].Description != "first text" {
		t.Fatalf("miss: %+v %v", jobs, err)
	}
	if err := s.SaveExtraction(ctx, "CVE-1", jobs[0].Hash, []Precondition{pc("a.b")}); err != nil {
		t.Fatal(err)
	}
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Errorf("hit: still a candidate %+v", jobs)
	}
	// the same description again (next scan) stays a hit
	withDesc(t, s, "a1", "CVE-1", "first text")
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Errorf("same text re-queued")
	}
	// a changed description re-extracts, and the old result is not used meanwhile
	withDesc(t, s, "a1", "CVE-1", "second text")
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 || jobs[0].Description != "second text" {
		t.Fatalf("changed text: %+v", jobs)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); len(m) != 0 {
		t.Errorf("a result for the old description is still used: %+v", m)
	}
	// a result for the old hash is dropped, not cached
	oldHash := descHash("first text")
	if err := s.SaveExtraction(ctx, "CVE-1", oldHash, []Precondition{pc("a.b")}); err != nil {
		t.Fatal(err)
	}
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
		t.Errorf("a stale result was cached: %+v", jobs)
	}
	// invalid preconditions are refused by the store as well
	for _, bad := range [][]Precondition{
		{{Fact: "Bad Key", Question: "q?", Safe: "false"}},
		{{Fact: "a", Question: "q\n?", Safe: "false"}},
		{{Fact: "a", Question: strings.Repeat("x", MaxPreconditionRunes+1), Safe: "false"}},
		{pc("a"), pc("b"), pc("c"), pc("d"), pc("e"), pc("f")},
	} {
		if err := s.SaveExtraction(ctx, "CVE-1", jobs[0].Hash, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestExtractionFailureBackoff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	withDesc(t, s, "a1", "CVE-1", "text")
	jobs, _ := s.ExtractionCandidates(ctx, 10)
	h := jobs[0].Hash
	if err := s.SaveExtractionFailure(ctx, "CVE-1", h, "llm: request: boom\nline two"); err != nil {
		t.Fatal(err)
	}
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Fatalf("a failed one is retried at once: %+v", jobs)
	}
	now = now.Add(4 * time.Minute)
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Errorf("retried before 5 minutes")
	}
	now = now.Add(2 * time.Minute)
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
		t.Fatalf("not retried after the backoff")
	}
	if err := s.SaveExtractionFailure(ctx, "CVE-1", h, strings.Repeat("e", 1000)); err != nil { // second failure: 10 minutes
		t.Fatal(err)
	}
	now = now.Add(9 * time.Minute)
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Errorf("the backoff did not grow")
	}
	now = now.Add(2 * time.Minute)
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
		t.Errorf("not retried after 10 minutes")
	}
	st, err := s.ExtractionStats(ctx)
	if err != nil || st.Failed != 1 || st.Cached != 0 || st.Pending != 1 || len([]rune(st.LastError)) != 200 || strings.Contains(st.LastError, "text") {
		t.Errorf("stats %+v %v", st, err)
	}
	// a changed description is tried at once, whatever the backoff
	_ = s.SaveExtractionFailure(ctx, "CVE-1", h, "x")
	withDesc(t, s, "a1", "CVE-1", "other text")
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 || jobs[0].Description != "other text" {
		t.Errorf("changed text must be extracted at once: %+v", jobs)
	}
	// success clears the failure
	if err := s.SaveExtraction(ctx, "CVE-1", jobs[0].Hash, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.ExtractionStats(ctx); st.Failed != 0 || st.Cached != 1 || st.Pending != 0 || st.LastError != "" {
		t.Errorf("stats after success %+v", st)
	}
}

func TestExtractionCandidatesOrderAndScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Pkg: "a", Installed: "1", VulnID: "CVE-LOW", Severity: "LOW", Status: "affected", Description: "d"},
		{Pkg: "b", Installed: "1", VulnID: "CVE-CRIT", Severity: "CRITICAL", Status: "affected", Description: "d"},
		{Pkg: "c", Installed: "1", VulnID: "CVE-HIGH", Severity: "HIGH", Status: "affected", Description: "d"},
		{Pkg: "d", Installed: "1", VulnID: "CVE-NODESC", Severity: "CRITICAL", Status: "affected"},
	}
	if err := s.SaveScan(ctx, "h1", "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	jobs, _ := s.ExtractionCandidates(ctx, 2)
	if len(jobs) != 2 || jobs[0].VulnID != "CVE-CRIT" || jobs[1].VulnID != "CVE-HIGH" {
		t.Errorf("order/limit: %+v", jobs)
	}
	// a host that is gone is no source of work
	if err := s.ReplaceSnapshot(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Errorf("work for a vanished host: %+v", jobs)
	}
}

func TestMatchPreconditionsTruthTable(t *testing.T) {
	t.Parallel()
	now := "2026-06-01T00:00:00Z"
	future, past := "2026-07-01T00:00:00Z", "2026-05-01T00:00:00Z"
	fact := func(k, v, exp string) Fact { return Fact{Key: k, Value: v, ExpiresAt: exp} }
	cases := []struct {
		name                   string
		ps                     []Precondition
		facts                  []Fact
		probable               bool
		sat, missing, mismatch int
	}{
		{"all satisfied", []Precondition{pc("a"), pc("b")}, []Fact{fact("a", "false", future), fact("b", "false", future)}, true, 2, 0, 0},
		{"trim and case", []Precondition{pc("a")}, []Fact{fact("a", "  FALSE ", future)}, true, 1, 0, 0},
		{"one missing", []Precondition{pc("a"), pc("b")}, []Fact{fact("a", "false", future)}, false, 1, 1, 0},
		{"value mismatch", []Precondition{pc("a")}, []Fact{fact("a", "true", future)}, false, 0, 0, 1},
		{"mismatch and satisfied", []Precondition{pc("a"), pc("b")}, []Fact{fact("a", "true", future), fact("b", "false", future)}, false, 1, 0, 1},
		{"expired fact", []Precondition{pc("a")}, []Fact{fact("a", "false", past)}, false, 0, 1, 0},
		{"expiring exactly now", []Precondition{pc("a")}, []Fact{fact("a", "false", now)}, false, 0, 1, 0},
		{"no preconditions", nil, []Fact{fact("a", "false", future)}, false, 0, 0, 0},
		{"no facts", []Precondition{pc("a")}, nil, false, 0, 1, 0},
		{"substring is not equal", []Precondition{pc("a")}, []Fact{fact("a", "false positive", future)}, false, 0, 0, 1},
		{"other key", []Precondition{pc("a")}, []Fact{fact("ab", "false", future)}, false, 0, 1, 0},
	}
	for _, c := range cases {
		m := MatchPreconditions(c.ps, c.facts, now)
		if m.Probable() != c.probable || len(m.Satisfied) != c.sat || len(m.Missing) != c.missing || len(m.Mismatched) != c.mismatch {
			t.Errorf("%s: %+v", c.name, m)
		}
	}
}

// sugEnv: host a1 (tenant a) has CVE-1 and CVE-2 with extracted preconditions; b1 has CVE-1.
func sugEnv(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s := assessEnv(t)
	for _, h := range []string{"a1", "b1", "n1"} {
		withDesc(t, s, h, "CVE-1", "desc one")
	}
	fs := []Finding{
		{Pkg: "gitlab", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t1", Description: "desc one"},
		{Pkg: "q", Installed: "1", VulnID: "CVE-2", Severity: "CRITICAL", Status: "affected", Title: "t2", Description: "desc two"},
	}
	if err := s.SaveScan(ctx, "a1", "z", "db", fs); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveExtraction(ctx, "CVE-1", descHash("desc one"), []Precondition{pc("gitlab.public_repos")}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveExtraction(ctx, "CVE-2", descHash("desc two"), []Precondition{pc("x.one"), pc("x.two")}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSuggestions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := sugEnv(t)
	got := func(sc Scope, host string) map[string]*Suggestion {
		m, err := s.SuggestionsScoped(ctx, sc, host)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// no facts: questions only
	m := got(AllScope, "a1")
	if m["CVE-1"] == nil || m["CVE-1"].Probable || len(m["CVE-1"].Questions) != 1 || len(m["CVE-2"].Questions) != 2 {
		t.Fatalf("no facts: %+v", m)
	}
	// the safe fact makes CVE-1 probable; CVE-2 still asks only the missing one
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "gitlab.public_repos", "False", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "x.one", "false", 0); err != nil {
		t.Fatal(err)
	}
	m = got(AllScope, "a1")
	if !m["CVE-1"].Probable || len(m["CVE-1"].Questions) != 0 || m["CVE-1"].Matched[0].Value != "False" {
		t.Errorf("probable: %+v", m["CVE-1"])
	}
	if m["CVE-2"].Probable || len(m["CVE-2"].Questions) != 1 || m["CVE-2"].Questions[0].Fact != "x.two" || len(m["CVE-2"].Matched) != 1 {
		t.Errorf("partial: %+v", m["CVE-2"])
	}
	// a contradicting fact: no suggestion and no question for that CVE
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "x.two", "true", 0); err != nil {
		t.Fatal(err)
	}
	if m = got(AllScope, "a1"); m["CVE-2"] != nil {
		t.Errorf("contradicted CVE suggested: %+v", m["CVE-2"])
	}
	// suggestions never change state: no assessment rows, counts unchanged
	if o, a := openCount(t, s, AllScope, "a1"); o != 2 || a != 0 {
		t.Errorf("counts changed: open %d assessed %d", o, a)
	}
	v, _, _ := s.AssessmentViewScoped(ctx, AllScope, "a1", "CVE-1")
	if len(v.History) != 0 {
		t.Errorf("a suggestion wrote an assessment")
	}
	// scope: tenant b cannot read tenant a's host, and its own host has no facts
	if m = got(TenantScope("b"), "a1"); m != nil {
		t.Errorf("leak: %+v", m)
	}
	if m = got(TenantScope("a"), "b1"); m != nil {
		t.Errorf("leak: %+v", m)
	}
	if m = got(TenantScope("a"), "n1"); m != nil {
		t.Errorf("unassigned host: %+v", m)
	}
	if m = got(Scope{}, "a1"); m != nil {
		t.Errorf("empty scope: %+v", m)
	}
	if m = got(TenantScope("b"), "b1"); m["CVE-1"] == nil || len(m["CVE-1"].Questions) != 1 {
		t.Errorf("own host: %+v", m)
	}
}

func TestSuggestionsExistingAssessmentAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := sugEnv(t)
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "gitlab.public_repos", "false", 10); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); !m["CVE-1"].Probable || m["CVE-1"].Context {
		t.Fatalf("setup: %+v", m["CVE-1"])
	}
	// a current human assessment (any state) turns the hint into context only
	in := notAffected("a1", "CVE-1")
	in.ReliesOn = []string{"gitlab.public_repos"}
	in.ExpiryDays = 5
	if _, err := s.AssessScoped(ctx, AllScope, "admin", in); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); !m["CVE-1"].Context {
		t.Errorf("not context: %+v", m["CVE-1"])
	}
	// the human assessment expires: the finding is open again and the hint is a suggestion again
	now = now.Add(6 * 24 * time.Hour)
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); m["CVE-1"] == nil || m["CVE-1"].Context {
		t.Errorf("expired assessment still suppresses: %+v", m["CVE-1"])
	}
	// the fact expires: the precondition is missing again (a question, not a suggestion)
	now = now.Add(5 * 24 * time.Hour)
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); m["CVE-1"].Probable || len(m["CVE-1"].Questions) != 1 {
		t.Errorf("expired fact still satisfies: %+v", m["CVE-1"])
	}
	// affected by a human: context too
	now = now.Add(time.Hour)
	if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: "a1", VulnID: "CVE-1", State: AssessAffected}); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); !m["CVE-1"].Context {
		t.Errorf("affected: %+v", m["CVE-1"])
	}
}

func TestSuggestionNoteHasNoAIText(t *testing.T) {
	t.Parallel()
	m := []Matched{{Precondition{"b.k", "AI QUESTION", "false"}, "False"}, {Precondition{"a.k", "AI QUESTION", "no"}, "no"}}
	n := SuggestionNote(m)
	if strings.Contains(n, "AI QUESTION") || !strings.Contains(n, "a.k=no, b.k=False") || len([]rune(n)) > MaxNoteRunes {
		t.Errorf("%q", n)
	}
	if ks := RelyKeys(append(m, m[0])); len(ks) != 2 || ks[0] != "a.k" {
		t.Errorf("keys %v", ks)
	}
	long := make([]Matched, 5)
	for i := range long {
		long[i] = Matched{Precondition{"k" + string(rune('a'+i)), "q", "v"}, strings.Repeat("v", 200)}
	}
	if n := SuggestionNote(long); len([]rune(n)) > MaxNoteRunes {
		t.Errorf("note too long: %d", len([]rune(n)))
	}
}

func TestExtractionGivesUpAfterMaxFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := assessEnv(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	withDesc(t, s, "a1", "CVE-1", "text")
	jobs, _ := s.ExtractionCandidates(ctx, 10)
	h := jobs[0].Hash
	for i := 1; i <= ExtractMaxFails; i++ {
		if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
			t.Fatalf("failure %d: not a candidate", i)
		}
		if err := s.SaveExtractionFailure(ctx, "CVE-1", h, "boom"); err != nil {
			t.Fatal(err)
		}
		now = now.Add(24 * time.Hour) // far beyond any backoff
	}
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 0 {
		t.Fatalf("retried after %d failures: %+v", ExtractMaxFails, jobs)
	}
	if st, _ := s.ExtractionStats(ctx); st.Failed != 1 || st.Pending != 0 {
		t.Errorf("stats %+v", st)
	}
	withDesc(t, s, "a1", "CVE-1", "other text")
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
		t.Fatalf("a new description must be tried again")
	}
	if err := s.SaveExtractionFailure(ctx, "CVE-1", jobs[0].Hash, "boom"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)
	if jobs, _ = s.ExtractionCandidates(ctx, 10); len(jobs) != 1 {
		t.Errorf("the failure count did not reset with the new description")
	}
}

// A precondition about an unrelated product (steered by the advisory text) is
// never "probably not affected"; the question stays.
func TestSuggestionsUnrelatedFactIsNotProbable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := sugEnv(t)
	if err := s.SaveExtraction(ctx, "CVE-2", descHash("desc two"), []Precondition{{Fact: "os.linux", Question: "Does the host run Linux?", Safe: "yes"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "os.linux", "yes", 10); err != nil {
		t.Fatal(err)
	}
	m, _ := s.SuggestionsScoped(ctx, AllScope, "a1")
	if g := m["CVE-2"]; g == nil || g.Probable || len(g.Matched) != 0 || len(g.Questions) != 1 {
		t.Fatalf("unrelated fact: %+v", g)
	}
	// a fact keyed by the package of the finding (q), case-insensitive, is probable
	if err := s.SaveExtraction(ctx, "CVE-2", descHash("desc two"), []Precondition{{Fact: "q.mod", Question: "q?", Safe: "yes"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "q.mod", "yes", 10); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); !m["CVE-2"].Probable {
		t.Errorf("related fact not probable: %+v", m["CVE-2"])
	}
}

func TestFactsMatchPackagesNormalisation(t *testing.T) {
	t.Parallel()
	ms := []Matched{{Precondition: Precondition{Fact: "Openssl.x"}}}
	for _, n := range [][]string{{"libssl-dev", "openssl"}, {"openssl-common"}, {"libopenssl"}} {
		if !factsMatchPackages(ms, n) {
			t.Errorf("%v should match", n)
		}
	}
	if factsMatchPackages(ms, []string{"bash", ""}) || factsMatchPackages(nil, []string{"openssl"}) {
		t.Error("unrelated matched")
	}
}

func TestFactsMatchPackagesSSH(t *testing.T) {
	t.Parallel()
	ms := []Matched{{Precondition: Precondition{Fact: "ssh.password_login"}}}
	for _, n := range [][]string{{"openssh-server"}, {"openssh-client", "openssh-sftp-server"}, {"dropbear-bin"}} {
		if !factsMatchPackages(ms, n) {
			t.Errorf("%v should match an ssh fact", n)
		}
	}
	if factsMatchPackages(ms, []string{"openssl", "bash"}) {
		t.Error("ssh fact matched a host without an SSH package")
	}
}

func TestSuggestionsKEVAndEPSSNeverProbable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := sugEnv(t)
	if _, err := s.SetFactScoped(ctx, AllScope, "admin", "a1", "gitlab.public_repos", "false", 10); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); !m["CVE-1"].Probable {
		t.Fatalf("setup: %+v", m["CVE-1"])
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO epss(cve,score,percentile) VALUES ('CVE-1',0.5,0.9)`); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); m["CVE-1"].Probable || len(m["CVE-1"].Questions) != 1 {
		t.Errorf("high EPSS still probable: %+v", m["CVE-1"])
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM epss`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO kev(cve,date_added,ransomware,vendor_project,product) VALUES ('CVE-1','x',0,'','')`); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SuggestionsScoped(ctx, AllScope, "a1"); m["CVE-1"].Probable {
		t.Errorf("KEV still probable: %+v", m["CVE-1"])
	}
}
