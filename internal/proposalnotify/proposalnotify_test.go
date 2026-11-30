package proposalnotify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/notify"
	"patchsight/internal/store"
)

type fakeSender struct {
	mu   sync.Mutex
	msgs []notify.Message
	err  error
	n    int // calls, including failed ones
}

func (f *fakeSender) Send(_ context.Context, m notify.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, m)
	return nil
}

type fakeLLM struct {
	err   error
	calls int
}

func (f *fakeLLM) Summarize(_ context.Context, _, _ string, fs []llm.Finding) (*llm.Summary, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &llm.Summary{Summary: "Zusammenfassung " + fs[0].VulnID, RiskNotes: []string{"Hinweis"}}, nil
}

type env struct {
	t     *testing.T
	st    *store.Store
	clock time.Time
	snd   *fakeSender
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, st: st, clock: time.Now(), snd: &fakeSender{}}
}

// loop returns a fresh Loop (as after a restart) on the same database.
func (e *env) loop(sum Summarizer) *Loop {
	return &Loop{
		Store: e.st, Targets: []Target{{Name: "matrix", Sender: e.snd}}, Summarizer: sum,
		PublicURL: "https://pw.example", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return e.clock },
	}
}

func (e *env) scan(vulnID string) {
	e.t.Helper()
	ctx := context.Background()
	f := store.Finding{Pkg: "bash", Installed: "5", VulnID: vulnID, Severity: "HIGH", FixedVersion: "6", Status: "affected", Title: "bash: bad"}
	if err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{f}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, "web1", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) proposal() store.Proposal {
	e.t.Helper()
	ps, err := e.st.ListProposals(context.Background(), 1)
	if err != nil || len(ps) != 1 {
		e.t.Fatalf("proposal: %v %v", ps, err)
	}
	return ps[0]
}

func (e *env) approve(p store.Proposal, statuses ...string) {
	e.t.Helper()
	ctx := context.Background()
	id, err := e.st.CreateProposalApproval(ctx, "admin", p.ID, p.Host, p.Template, `{}`)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, s := range statuses {
		if err := e.st.FinishApproval(ctx, "system", id, s, 1, ""); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) titles() []string {
	var out []string
	for _, m := range e.snd.msgs {
		out = append(out, m.Title)
	}
	return out
}

func TestOpenNotifiesWithSummary(t *testing.T) {
	e := newEnv(t)
	l := e.loop(&fakeLLM{})
	l.Tick(context.Background()) // initialises the cursor on the empty history
	e.scan("CVE-2026-1")
	l.Tick(context.Background())

	if len(e.snd.msgs) != 1 {
		t.Fatalf("want 1 message, got %v", e.titles())
	}
	m, p := e.snd.msgs[0], e.proposal()
	if m.Link != "https://pw.example/proposals/1" || p.ID != 1 {
		t.Errorf("link = %q", m.Link)
	}
	if !strings.Contains(m.Text, "Fix: upgrade 1 package: bash") {
		t.Errorf("no fix summary: %q", m.Text)
	}
	if !strings.Contains(m.Text, "Zusammenfassung CVE-2026-1") || !strings.Contains(m.Text, "CVE-2026-1 bash") {
		t.Errorf("text = %q", m.Text)
	}
	if m.Severity != notify.SevHigh {
		t.Errorf("severity = %q", m.Severity)
	}
	if !strings.Contains(p.AISummary, "Zusammenfassung") || p.State != store.StateOpen {
		t.Errorf("summary not stored or state changed: %+v", p)
	}
}

func TestOpenNotifiesWithoutSummaryWhenLLMFails(t *testing.T) {
	e := newEnv(t)
	f := &fakeLLM{err: errors.New("down")}
	l := e.loop(f)
	l.Tick(context.Background())
	e.scan("CVE-2026-1")
	l.Tick(context.Background())

	if len(e.snd.msgs) != 1 || strings.Contains(e.snd.msgs[0].Text, "AI summary") {
		t.Fatalf("want one message without summary: %+v", e.snd.msgs)
	}
	if p := e.proposal(); p.AISummary != "" {
		t.Errorf("summary stored despite failure")
	}
	// No retry storm: the next ticks do not call the LLM again within the retry window.
	l.Tick(context.Background())
	l.Tick(context.Background())
	if f.calls != 1 {
		t.Errorf("LLM calls = %d, want 1", f.calls)
	}
	// After the window the summary is tried again (and now arrives), but the
	// notification is not repeated.
	f.err = nil
	e.clock = e.clock.Add(summaryRetry + time.Second)
	l.Tick(context.Background())
	if f.calls != 2 || e.proposal().AISummary == "" || len(e.snd.msgs) != 1 {
		t.Errorf("calls=%d msgs=%d", f.calls, len(e.snd.msgs))
	}
}

func TestSummaryForPreexistingOpenProposal(t *testing.T) {
	e := newEnv(t)
	e.scan("CVE-2026-1") // before the first start of the loop
	l := e.loop(&fakeLLM{})
	l.Tick(context.Background())
	if e.proposal().AISummary == "" {
		t.Error("existing open proposal got no summary")
	}
	if len(e.snd.msgs) != 0 {
		t.Errorf("history was announced: %v", e.titles())
	}
}

func TestFinalStatesNotify(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil)
	l.Tick(context.Background())

	// still_vulnerable: the same CVE is still there after a newer package list.
	e.scan("CVE-2026-1")
	p := e.proposal()
	e.approve(p, "started", "success")
	later := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	if err := e.st.SyncProposals(context.Background(), "web1", later); err != nil {
		t.Fatal(err)
	}
	l.Tick(context.Background())
	want := []string{"Fix proposal #1 for web1: 1 fixable CVE/package pairs", "Still vulnerable on web1 after the fix (proposal #1)"}
	if got := e.titles(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("titles = %q", got)
	}

	// verified_fixed on a different CVE: new proposal, approve, finding gone.
	e.scan("CVE-2026-2")
	p = e.proposal()
	e.approve(p, "started", "success")
	if err := e.st.SaveScan(context.Background(), "web1", "h2", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(context.Background(), "web1", time.Now().Add(2*time.Minute).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	// failed on a third proposal.
	e.scan("CVE-2026-3")
	e.approve(e.proposal(), "failed")
	l.Tick(context.Background())
	got := strings.Join(e.titles()[2:], "|")
	for _, w := range []string{"proposal #2", "Fix verified on web1 (proposal #2)", "Fix failed on web1 (proposal #3)"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	for _, m := range e.snd.msgs {
		if !strings.HasPrefix(m.Link, "https://pw.example/proposals/") {
			t.Errorf("link %q", m.Link)
		}
	}
	// approved/started/awaiting_rescan are not announced.
	for _, s := range e.titles() {
		if strings.Contains(s, "approved") || strings.Contains(s, "started") {
			t.Errorf("unexpected message %q", s)
		}
	}
}

func TestRestartDoesNotResend(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil)
	l.Tick(context.Background())
	e.scan("CVE-2026-1")
	l.Tick(context.Background())
	l.Tick(context.Background())
	if len(e.snd.msgs) != 1 {
		t.Fatalf("msgs = %d", len(e.snd.msgs))
	}
	l2 := e.loop(nil) // restart: new process state, same database
	l2.Tick(context.Background())
	if len(e.snd.msgs) != 1 {
		t.Fatalf("restart resent: %d", len(e.snd.msgs))
	}
}

func TestExistingHistoryIsNotAnnouncedOnFirstStart(t *testing.T) {
	e := newEnv(t)
	e.scan("CVE-2026-1")
	e.loop(nil).Tick(context.Background())
	if e.snd.n != 0 {
		t.Fatalf("first start announced history: %d calls", e.snd.n)
	}
}

func TestOldEventsAreSkipped(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil)
	l.Tick(context.Background())
	e.scan("CVE-2026-1")
	e.clock = e.clock.Add(48 * time.Hour) // notifications were off for two days
	l.Tick(context.Background())
	if e.snd.n != 0 {
		t.Fatalf("stale event sent")
	}
	e.clock = e.clock.Add(time.Hour)
	l.Tick(context.Background())
	if e.snd.n != 0 {
		t.Fatalf("stale event retried")
	}
}

func TestFailingNotifierRetriesWithBackoff(t *testing.T) {
	e := newEnv(t)
	other := &fakeSender{}
	l := e.loop(nil)
	l.Targets = append(l.Targets, Target{Name: "rocketchat", Sender: other})
	l.Tick(context.Background())
	e.snd.err = errors.New("notify matrix: status 502")
	e.scan("CVE-2026-1")

	l.Tick(context.Background())
	if e.snd.n != 1 || len(other.msgs) != 1 {
		t.Fatalf("failing=%d healthy=%d: the healthy target must not be blocked", e.snd.n, len(other.msgs))
	}
	// No hot loop: ticks inside the backoff window do not call the target.
	for i := 0; i < 5; i++ {
		l.Tick(context.Background())
	}
	if e.snd.n != 1 {
		t.Fatalf("hot loop: %d calls", e.snd.n)
	}
	// Backoff grows.
	e.clock = e.clock.Add(backoffBase + time.Second)
	l.Tick(context.Background())
	if e.snd.n != 2 {
		t.Fatalf("no retry after backoff: %d", e.snd.n)
	}
	e.clock = e.clock.Add(backoffBase + time.Second) // 31s < 60s second step
	l.Tick(context.Background())
	if e.snd.n != 2 {
		t.Fatalf("backoff did not grow: %d", e.snd.n)
	}
	// The target recovers: the message is delivered once, the healthy one is not repeated.
	e.snd.err = nil
	e.clock = e.clock.Add(backoffMax)
	l.Tick(context.Background())
	l.Tick(context.Background())
	if len(e.snd.msgs) != 1 || len(other.msgs) != 1 {
		t.Fatalf("failing=%d healthy=%d", len(e.snd.msgs), len(other.msgs))
	}
}

// The retry ladder survives a restart: a new process neither retries inside the
// window of the old one nor starts again at the first step.
func TestBackoffSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.loop(nil)
	l.Tick(ctx)
	e.snd.err = errors.New("notify matrix: status 502")
	e.scan("CVE-2026-1")
	l.Tick(ctx) // failure 1: next try in 30s
	e.clock = e.clock.Add(backoffBase + time.Second)
	l.Tick(ctx) // failure 2: next try in 60s
	if e.snd.n != 2 {
		t.Fatalf("calls = %d", e.snd.n)
	}

	for i := 0; i < 3; i++ { // restarts inside the window: no burst, no resend
		l = e.loop(nil)
		l.Tick(ctx)
		e.clock = e.clock.Add(time.Second)
	}
	if e.snd.n != 2 {
		t.Fatalf("restart ignored the backoff window: %d calls", e.snd.n)
	}

	e.clock = e.clock.Add(backoffBase + time.Second) // 30s later: still inside the 60s step of failure 2
	l = e.loop(nil)
	l.Tick(ctx)
	if e.snd.n != 2 {
		t.Fatalf("restart restarted the ladder at the first step: %d calls", e.snd.n)
	}

	e.clock = e.clock.Add(backoffBase) // window over
	e.snd.err = nil
	l = e.loop(nil)
	l.Tick(ctx)
	if len(e.snd.msgs) != 1 {
		t.Fatalf("not delivered after the window: %d", len(e.snd.msgs))
	}
	// Recovered: the state is gone, the next failure starts at the first step.
	if f, _, _ := e.st.NotifyBackoff(ctx, "matrix"); f != 0 {
		t.Errorf("backoff not cleared after success: %d", f)
	}
}

// onSummarize runs a hook inside the LLM call (to change the data while it works).
type onSummarize struct {
	hook  func()
	calls int
}

func (f *onSummarize) Summarize(_ context.Context, _, _ string, fs []llm.Finding) (*llm.Summary, error) {
	f.calls++
	if f.hook != nil {
		h := f.hook
		f.hook = nil
		h()
	}
	return &llm.Summary{Summary: "Zusammenfassung " + fs[0].VulnID}, nil
}

// The targets change while the LLM works: its answer describes the old set and
// is dropped, and the new set gets its own summary on the next tick, without
// waiting for the 5 minute retry window of the old one.
func TestSummaryIsRegeneratedWhenTargetsChange(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.scan("CVE-2026-1")
	sum := &onSummarize{hook: func() { e.scan("CVE-2026-2") }}
	l := e.loop(sum)
	l.Tick(ctx)
	if p := e.proposal(); p.AISummary != "" {
		t.Fatalf("summary of the old targets was stored: %q", p.AISummary)
	}
	l.Tick(ctx) // same clock: the old request's retry window must not block the new targets
	p := e.proposal()
	if sum.calls != 2 || !strings.Contains(p.AISummary, "CVE-2026-2") {
		t.Fatalf("calls=%d summary=%q", sum.calls, p.AISummary)
	}
}

func TestBothDisabledMakesNoCalls(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil)
	l.Targets = nil
	e.scan("CVE-2026-1")
	l.Tick(context.Background())
	if e.snd.n != 0 || e.proposal().AISummary != "" {
		t.Fatal("work done without targets or LLM")
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	e := newEnv(t)
	l := e.loop(nil)
	l.Interval = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestAISummaryLinesAreQuoted(t *testing.T) {
	got := quoteAILines("first\nSemaphore: template os_update fits\n- note")
	for _, l := range strings.Split(got, "\n") {
		if !strings.HasPrefix(l, "| ") {
			t.Errorf("line %q is not quoted", l)
		}
	}
	e := newEnv(t)
	l := e.loop(&fakeLLM{})
	l.Tick(context.Background())
	e.scan("CVE-2026-1")
	l.Tick(context.Background())
	if len(e.snd.msgs) != 1 || !strings.Contains(e.snd.msgs[0].Text, "\n| Zusammenfassung CVE-2026-1\n| - Hinweis") {
		t.Errorf("summary not quoted: %+v", e.snd.msgs)
	}
}

// Retry-blocked rows are excluded in SQL, so they cannot fill the window.
func TestSummarySkipsRetryBlockedRows(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.scan("CVE-2026-1")
	p := e.proposal()
	ps, err := e.st.OpenProposalsWithoutSummarySkip(ctx, 5, nil)
	if err != nil || len(ps) != 1 {
		t.Fatalf("no skip: %v %v", ps, err)
	}
	ps, err = e.st.OpenProposalsWithoutSummarySkip(ctx, 5, []store.ProposalKey{{ID: p.ID, TargetHash: p.TargetHash}})
	if err != nil || len(ps) != 0 {
		t.Fatalf("skip: %v %v", ps, err)
	}
	ps, _ = e.st.OpenProposalsWithoutSummarySkip(ctx, 5, []store.ProposalKey{{ID: p.ID, TargetHash: "other"}})
	if len(ps) != 1 {
		t.Fatalf("other hash skipped: %v", ps)
	}
}
