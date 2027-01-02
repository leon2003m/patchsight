package store

import (
	"context"
	"strings"
	"testing"
)

// vexFinding is a critical, remotely exploitable code-exec finding (tier now),
// optionally with a maintainer statement.
func vexFinding(cve, status string) Finding {
	return Finding{
		Pkg: "libx", Installed: "1", VulnID: cve, Severity: "CRITICAL", Status: "affected",
		AttackVector: VecNetwork, PrivRequired: PrivNone, UserInteraction: "none", Impact: ImpactCodeExec, RemoteUnauth: true,
		FixedVersion: "2", VexStatus: status, VexStatement: "vulnerable_code_not_in_execute_path", VexSource: "OpenVEX", VexURL: "https://vex.example/doc",
	}
}

func vexEnv(t *testing.T, on bool) *Store {
	t.Helper()
	s := imageEnv(t)
	s.SetVEX(on, 0)
	loadFeeds(t, s)
	fs := []Finding{
		vexFinding("CVE-1", VexNotAffected), vexFinding("CVE-2", VexFixed), vexFinding("CVE-3", VexAffected),
		vexFinding("CVE-4", VexInvestigate), vexFinding("CVE-5", ""),
	}
	if err := s.SaveImageScan(context.Background(), dg("1"), repoNC+"@"+dg("1"), "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	return s
}

// tiersOf lists the tier of every container finding of host a1 on /vulns, by
// both list implementations, and checks that they agree.
func tiersOf(t *testing.T, s *Store, host string) map[string]string {
	t.Helper()
	ctx := context.Background()
	f := CombinedFilter{FindingFilter: FindingFilter{Host: host}, Location: LocContainer}
	fast, err := s.ListCombinedScoped(ctx, AllScope, f, 100)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := s.listCombinedSlow(ctx, AllScope, f, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range fast.Findings {
		out[l.VulnID] = l.Priority()
	}
	for _, l := range slow.Findings {
		if out[l.VulnID] != l.Priority() {
			t.Errorf("%s: fast path %q, slow path %q", l.VulnID, out[l.VulnID], l.Priority())
		}
	}
	if fast.Total != slow.Total || len(fast.Findings) != len(slow.Findings) {
		t.Errorf("fast %d/%d slow %d/%d", fast.Total, len(fast.Findings), slow.Total, len(slow.Findings))
	}
	for tier, c := range slow.Counts {
		if fast.Counts[tier] != c {
			t.Errorf("tier %s: fast %+v slow %+v", tier, fast.Counts[tier], c)
		}
	}
	return out
}

func TestVEXLowersOnlyNotAffectedAndFixed(t *testing.T) {
	t.Parallel()
	s := vexEnv(t, true)
	got := tiersOf(t, s, "a1")
	want := map[string]string{"CVE-1": TierPlan, "CVE-2": TierPlan, "CVE-3": TierNow, "CVE-4": TierNow, "CVE-5": TierNow}
	if len(got) != 5 {
		t.Fatalf("a lowered finding must stay listed: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: tier %q, want %q", k, got[k], v)
		}
	}
	l, _ := s.ListCombinedScoped(context.Background(), AllScope, CombinedFilter{FindingFilter: FindingFilter{Host: "a1"}, Location: LocContainer}, 100)
	for _, f := range l.Findings {
		switch f.VulnID {
		case "CVE-1", "CVE-2":
			if f.Vex == nil || !f.Vex.Lowered || f.Vex.Statement == "" || f.Vex.URL == "" {
				t.Errorf("%s: %+v", f.VulnID, f.Vex)
			}
		case "CVE-3", "CVE-4":
			if f.Vex == nil || f.Vex.Lowered {
				t.Errorf("%s is display only: %+v", f.VulnID, f.Vex)
			}
		case "CVE-5":
			if f.Vex != nil {
				t.Errorf("no statement: %+v", f.Vex)
			}
		}
	}
	// host view: the lowered ones leave the "now" count but stay in the list and the totals
	d, _ := s.containerViews(context.Background(), "a1")
	if d[0].Total != 5 || d[0].Now != 3 || len(d[0].Findings) != 5 {
		t.Errorf("host view: total %d now %d listed %d", d[0].Total, d[0].Now, len(d[0].Findings))
	}
	for _, f := range d[0].Findings {
		if (f.VulnID == "CVE-1" || f.VulnID == "CVE-2") != (f.Priority() == TierPlan) {
			t.Errorf("%s host view tier %s", f.VulnID, f.Priority())
		}
	}
}

func TestVEXOffChangesNothing(t *testing.T) {
	t.Parallel()
	s := vexEnv(t, false)
	for k, v := range tiersOf(t, s, "a1") {
		if v != TierNow {
			t.Errorf("%s: %s with the feature off", k, v)
		}
	}
	d, _ := s.containerViews(context.Background(), "a1")
	if d[0].Now != 5 {
		t.Errorf("now %d", d[0].Now)
	}
}

func TestVEXNeverLowersKEVOrHighEPSS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := vexEnv(t, true)
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-1", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-2", Score: 0.5, Percentile: 0.99}}, "d"); err != nil {
		t.Fatal(err)
	}
	got := tiersOf(t, s, "a1")
	if got["CVE-1"] != TierNow || got["CVE-2"] != TierNow {
		t.Errorf("KEV / high EPSS must win: %v", got)
	}
	// a low EPSS score does not stop the lowering
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-2", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
		t.Fatal(err)
	}
	if got = tiersOf(t, s, "a1"); got["CVE-2"] != TierPlan || got["CVE-1"] != TierNow {
		t.Errorf("low EPSS: %v", got)
	}
	d, _ := s.containerViews(ctx, "a1")
	if d[0].Now != 4 {
		t.Errorf("host view now %d, want 4 (only CVE-2 lowered)", d[0].Now)
	}
}

func TestVEXHumanAssessmentWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := vexEnv(t, true)
	in := imgNA("a1", "CVE-1")
	in.State = AssessAffected
	in.Justification, in.Note = "", "we run the exposed endpoint"
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", in); err != nil {
		t.Fatal(err)
	}
	got := tiersOf(t, s, "a1")
	if got["CVE-1"] != TierNow || got["CVE-2"] != TierPlan {
		t.Errorf("a1: %v", got)
	}
	d, _ := s.containerViews(ctx, "a1")
	if d[0].Now != 4 {
		t.Errorf("host view now %d, want 4", d[0].Now)
	}
	for _, f := range d[0].Findings {
		if f.VulnID == "CVE-1" && (f.Priority() != TierNow || f.Vex == nil || f.Vex.Lowered) {
			t.Errorf("CVE-1 host view: %s %+v", f.Priority(), f.Vex)
		}
	}
	// the assessment is per host: a2 still gets the maintainer's lowering
	if got = tiersOf(t, s, "a2"); got["CVE-1"] != TierPlan {
		t.Errorf("a2: %v", got)
	}
}

func TestVEXTextIsCleanedAndCapped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := vexEnv(t, true)
	f := vexFinding("CVE-1", VexNotAffected)
	f.VexStatement = "ok\x00\x1b[31m" + strings.Repeat("A", 5000) + "<script>"
	f.VexSource = "src\nline" + strings.Repeat("B", 500)
	f.VexURL = "javascript:alert(1)"
	g := vexFinding("CVE-2", "bogus-status")
	g.VexURL = "https://ok.example/a b"
	if err := s.SaveImageScan(ctx, dg("1"), repoNC+"@"+dg("1"), "db", 0, []Finding{f, g}); err != nil {
		t.Fatal(err)
	}
	d, _ := s.containerViews(ctx, "a1")
	by := map[string]ImageFinding{}
	for _, x := range d[0].Findings {
		by[x.VulnID] = x
	}
	v := by["CVE-1"].Vex
	if v == nil || len([]rune(v.Statement)) > maxVexStatementRunes || len([]rune(v.Source)) > maxVexSourceRunes || v.URL != "" {
		t.Fatalf("%+v", v)
	}
	if strings.ContainsAny(v.Statement+v.Source, "\x00\x1b\n") {
		t.Errorf("control characters kept: %q %q", v.Statement, v.Source)
	}
	if by["CVE-2"].Vex != nil {
		t.Errorf("unknown status must not be stored: %+v", by["CVE-2"].Vex)
	}
	if CleanVexURL("https://ok.example/a b") != "" || CleanVexURL("http://plain.example/") != "" || CleanVexURL("https://ok.example/x") == "" {
		t.Error("CleanVexURL")
	}
}

// A failed refresh of the act-now flags must reach the caller: the flags are
// stale then and start-up must not go on as if they were current.
func TestSetVEXReturnsRefreshError(t *testing.T) {
	t.Parallel()
	s := imageEnv(t)
	if s.path == "" {
		t.Skip("in-memory store has no writer path")
	}
	if err := s.SetVEX(true, 0.5); err != nil {
		t.Fatalf("healthy SetVEX: %v", err)
	}
	if _, err := s.db.Exec(`DROP TABLE summary_state`); err != nil {
		t.Fatal(err)
	}
	err := s.SetVEX(true, 0.7)
	if err == nil || !strings.Contains(err.Error(), "act-now flags") {
		t.Fatalf("want a refresh error, got %v", err)
	}
}
