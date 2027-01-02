package proposalnotify

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/store"
)

const (
	descCrit = "SECRET ADVISORY TEXT: when public repositories are enabled an attacker can run code"
	aiQ      = "AI QUESTION: does this host have public repos?"
)

// suggestEnv: web1 has a CRITICAL CVE (preconditions extracted from descCrit) and a LOW one.
// safe=true records the fact that satisfies the CVE's only precondition.
func suggestEnv(t *testing.T, safe bool) *env {
	t.Helper()
	e := newEnv(t)
	ctx := context.Background()
	fs := []store.Finding{
		{Pkg: "gitlab", Installed: "1", VulnID: "CVE-2026-CRIT", Severity: "CRITICAL", FixedVersion: "2", Status: "affected", Title: "gitlab: rce", Description: descCrit},
		{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-LOW", Severity: "LOW", FixedVersion: "6", Status: "affected", Title: "bash: meh"},
	}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	jobs, err := e.st.ExtractionCandidates(ctx, 5)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("%+v %v", jobs, err)
	}
	if err := e.st.SaveExtraction(ctx, "CVE-2026-CRIT", jobs[0].Hash, []store.Precondition{{Fact: "gitlab.public_repos", Question: aiQ, Safe: "false"}}); err != nil {
		t.Fatal(err)
	}
	if safe {
		if _, err := e.st.SetFactScoped(ctx, store.AllScope, "admin", "web1", "gitlab.public_repos", "false", 0); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// opened runs the loop (cursor first, then the proposal) and returns the one message.
func opened(t *testing.T, e *env, suggestions bool, sum Summarizer) notify.Message {
	t.Helper()
	ctx := context.Background()
	// the cursor starts at the end of the history: set it before the proposal exists
	l := e.loop(sum)
	l.Suggestions = suggestions
	l.Tick(ctx)
	if err := e.st.SyncProposals(ctx, "web1", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	l.Tick(ctx)
	if len(e.snd.msgs) != 1 {
		t.Fatalf("want 1 message, got %v", e.titles())
	}
	return e.snd.msgs[0]
}

func TestProbablyNotAffectedKeepsSeverityWithOneLine(t *testing.T) {
	base := opened(t, suggestEnv(t, true), false, nil)
	if base.Severity != notify.SevCritical || strings.Contains(base.Text, "AI:") {
		t.Fatalf("baseline (suggestions off): %q %q", base.Severity, base.Text)
	}
	m := opened(t, suggestEnv(t, true), true, nil)
	// the only critical CVE is probably not affected: the AI hint never lowers the severity
	if m.Severity != notify.SevCritical {
		t.Errorf("severity %q, want critical", m.Severity)
	}
	line := "AI: probably not affected: CVE-2026-CRIT (fact gitlab.public_repos). Confirm in the UI."
	if strings.Count(m.Text, "AI:") != 1 || !strings.Contains(m.Text, line) {
		t.Errorf("no single hint line: %q", m.Text)
	}
	// no description, no question, no fact value in the chat
	for _, leak := range []string{"SECRET ADVISORY", "AI QUESTION", "public repositories", "does this host"} {
		if strings.Contains(m.Text, leak) || strings.Contains(m.Title, leak) {
			t.Errorf("%q reached the chat: %q", leak, m.Text)
		}
	}
	// the finding stays in the message (it is not hidden), and the store did not change
	if !strings.Contains(m.Text, "CVE-2026-CRIT gitlab") {
		t.Errorf("the finding was dropped from the message: %q", m.Text)
	}
}

func TestHintNeverRaisesAttention(t *testing.T) {
	// the AI summary says "needs attention": the severity stays what the targets give
	sum := &attentionLLM{}
	m := opened(t, suggestEnv(t, true), true, sum)
	if m.Severity != notify.SevCritical {
		t.Errorf("severity %q: an AI summary changed the message severity", m.Severity)
	}
	if !strings.Contains(m.Text, "AI: probably not affected") || !strings.Contains(m.Text, "AI summary (display only") {
		t.Errorf("text %q", m.Text)
	}
	// the hint line sits before the summary block, not inside it
	if strings.Index(m.Text, "AI: probably") > strings.Index(m.Text, "AI summary") {
		t.Errorf("hint inside the AI summary: %q", m.Text)
	}
}

type attentionLLM struct{}

func (attentionLLM) Summarize(context.Context, string, string, []llm.Finding) (*llm.Summary, error) {
	return &llm.Summary{Summary: "Alles kritisch", NeedsAttention: true}, nil
}

func TestNoLineWithoutAllPreconditionsSatisfied(t *testing.T) {
	m := opened(t, suggestEnv(t, false), true, nil) // a question only, no fact yet
	if m.Severity != notify.SevCritical || strings.Contains(m.Text, "AI:") {
		t.Errorf("an open question changed the message: %q %q", m.Severity, m.Text)
	}
	// a contradicting fact
	e := suggestEnv(t, false)
	if _, err := e.st.SetFactScoped(context.Background(), store.AllScope, "admin", "web1", "gitlab.public_repos", "true", 0); err != nil {
		t.Fatal(err)
	}
	if m := opened(t, e, true, nil); m.Severity != notify.SevCritical || strings.Contains(m.Text, "AI:") {
		t.Errorf("a contradicted precondition changed the message: %q %q", m.Severity, m.Text)
	}
}

func TestNoLineWithHumanAssessment(t *testing.T) {
	e := suggestEnv(t, true)
	if _, err := e.st.AssessScoped(context.Background(), store.AllScope, "admin",
		store.AssessInput{Host: "web1", VulnID: "CVE-2026-CRIT", State: store.AssessAffected}); err != nil {
		t.Fatal(err)
	}
	if m := opened(t, e, true, nil); m.Severity != notify.SevCritical || strings.Contains(m.Text, "AI:") {
		t.Errorf("a human assessment must win over the hint: %q %q", m.Severity, m.Text)
	}
}

func TestSuggestionsOffIsPartOneBehaviour(t *testing.T) {
	// [llm] disabled: Suggestions is false even though a cached result and a fact exist
	m := opened(t, suggestEnv(t, true), false, nil)
	if m.Severity != notify.SevCritical || strings.Contains(m.Text, "AI:") {
		t.Errorf("%q %q", m.Severity, m.Text)
	}
}

func TestSuggestionLineBounds(t *testing.T) {
	ids := []string{"CVE-5", "CVE-1", "CVE-4", "CVE-2", "CVE-3"}
	facts := map[string][]string{}
	for _, id := range ids {
		facts[id] = []string{"a.b", "c.d"}
	}
	got := suggestionLine(ids, facts)
	want := "AI: probably not affected: CVE-1 (fact a.b, c.d); CVE-2 (fact a.b, c.d); CVE-3 (fact a.b, c.d); and 2 more. Confirm in the UI."
	if got != want {
		t.Errorf("%q", got)
	}
	if insertBeforeSummary("Fix: x", "L") != "Fix: x\nL" {
		t.Error("append")
	}
}
