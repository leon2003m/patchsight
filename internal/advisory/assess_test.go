package advisory

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/llm"
	"patchsight/internal/store"
)

func done(v string, f Flags, sum string, ev ...store.NoteEvidence) store.ReleaseNote {
	return store.ReleaseNote{Version: v, State: store.NotesDone, Security: f.Security, Feature: f.Feature, Bugfix: f.Bugfix, Breaking: f.Breaking, Summary: sum, Evidence: ev}
}

func TestAssessMergesAllReleasesInRange(t *testing.T) {
	notes := []store.ReleaseNote{
		done("v1.0.1", Flags{Bugfix: true}, "", store.NoteEvidence{Flag: "bugfix", Quotes: []string{"fixed a crash"}}),
		done("v1.0.2", Flags{Security: true, Bugfix: true}, "", store.NoteEvidence{Flag: "security", Quotes: []string{"CVE-1"}}, store.NoteEvidence{Flag: "bugfix", Quotes: []string{"x"}}),
		done("v1.0.3", Flags{Feature: true, Breaking: true}, "Dark mode\nNew API", store.NoteEvidence{Flag: "feature", Quotes: []string{"dark mode"}}),
		done("v0.9.0", Flags{Feature: true}, "old"), // below the installed version: ignored
		done("v1.0.4", Flags{Feature: true}, "newer than latest"),
	}
	a := Assess("1.0.0", "1.0.3", nil, notes)
	if !a.Update || a.ByVersion || !a.Flags.Security || !a.Flags.Feature || !a.Flags.Bugfix || !a.Flags.Breaking {
		t.Fatalf("flags: %+v", a)
	}
	if a.Summary != "Dark mode\nNew API" || !a.Flags.Notable() {
		t.Errorf("summary %q", a.Summary)
	}
	for _, e := range a.Evidence {
		if e.Source != SrcAI || e.Version == "" {
			t.Errorf("evidence: %+v", e)
		}
	}
}

func TestAssessAdvisorySecurityCannotBeRemoved(t *testing.T) {
	// the AI read the notes and found nothing but a bug fix; an advisory fixed in 1.0.2 still sets security
	notes := []store.ReleaseNote{done("1.0.2", Flags{Bugfix: true}, "", store.NoteEvidence{Flag: "bugfix", Quotes: []string{"q"}})}
	a := Assess("1.0.0", "1.0.2", []string{"1.0.1"}, notes)
	if !a.Flags.Security || a.ByVersion {
		t.Fatalf("%+v", a)
	}
	var adv bool
	for _, e := range a.Evidence {
		adv = adv || (e.Flag == "security" && e.Source == SrcAdvisory)
	}
	if !adv || !strings.Contains(a.Source(), "advisory") {
		t.Errorf("advisory source missing: %+v", a.Evidence)
	}
	// the AI adds feature on top
	notes[0] = done("1.0.2", Flags{Feature: true}, "s", store.NoteEvidence{Flag: "feature", Quotes: []string{"q"}})
	if a = Assess("1.0.0", "1.0.2", []string{"1.0.1"}, notes); !a.Flags.Security || !a.Flags.Feature {
		t.Fatalf("%+v", a)
	}
}

func TestAssessFallbackByVersion(t *testing.T) {
	pend := []store.ReleaseNote{{Version: "1.1.0", State: store.NotesPending}}
	a := Assess("1.0.0", "1.1.0", nil, pend)
	if !a.ByVersion || !a.Flags.Feature || a.Pending != 1 || !a.Held || a.Source() != "by version number, notes not analysed yet" {
		t.Fatalf("pending: %+v", a)
	}
	pend[0].Tried = true
	if a = Assess("1.0.0", "1.1.0", nil, pend); a.Held {
		t.Error("a failed try must not hold")
	}
	// nothing known (LLM off): the old result, never empty
	if a = Assess("1.0.0", "1.0.5", nil, nil); !a.ByVersion || !a.Flags.Bugfix || a.Flags.Notable() || !a.Flags.Any() {
		t.Fatalf("no notes: %+v", a)
	}
	// the notes say nothing that fits a label: not "clean", the version number is used
	empty := []store.ReleaseNote{done("1.0.5", Flags{}, "")}
	if a = Assess("1.0.0", "1.0.5", nil, empty); !a.ByVersion || !a.Flags.Any() {
		t.Fatalf("empty: %+v", a)
	}
	// a release without notes adds the version-number label
	none := []store.ReleaseNote{{Version: "1.1.0", State: store.NotesNone}}
	if a = Assess("1.0.0", "1.1.0", nil, none); !a.Flags.Feature || len(a.NoNotes) != 1 {
		t.Fatalf("none: %+v", a)
	}
	if a = Assess("1.1.0", "1.1.0", nil, none); a.Update {
		t.Fatal("no update expected")
	}
}

func TestAnnounceRuleMultiFlag(t *testing.T) {
	cases := []struct {
		f      Flags
		notify bool
	}{
		{Flags{Security: true, Feature: true}, true},
		{Flags{Security: true}, true},
		{Flags{Feature: true, Bugfix: true}, true},
		{Flags{Bugfix: true}, false},
		{Flags{Bugfix: true, Breaking: true}, false},
	}
	for _, c := range cases {
		if c.f.Notable() != c.notify {
			t.Errorf("%+v", c.f)
		}
	}
	if got := (Flags{Security: true, Feature: true}).Title(); got != "Security + feature release" {
		t.Errorf("title %q", got)
	}
}

// fakeAnalyzer is the test double of the release notes analyser: no model.
type fakeAnalyzer struct {
	calls int
	fn    func(notes string) (llm.NotesResult, error)
}

func (f *fakeAnalyzer) Analyze(_ context.Context, notes string) (llm.NotesResult, error) {
	f.calls++
	return f.fn(notes)
}
func (f *fakeAnalyzer) Model() string { return "fake-model" }

func TestUpdaterAnalysesNotesOnceAndAnnouncesMultiFlag(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{
		{Tag: "1.0.2", Body: "Fixes CVE-2026-9 in the parser.\nNew: dark mode."},
		{Tag: "1.0.1", Body: "Fixed a crash."},
		{Tag: "0.9.0", Body: "old"},
	}}
	an := &fakeAnalyzer{fn: func(notes string) (llm.NotesResult, error) {
		if strings.Contains(notes, "CVE-2026-9") {
			return llm.NotesResult{Security: true, Feature: true, Summary: "Dark mode.",
				Evidence: []llm.NoteEvidence{{Flag: "security", Quotes: []string{"Fixes CVE-2026-9"}}, {Flag: "feature", Quotes: []string{"New: dark mode."}}}}, nil
		}
		return llm.NotesResult{Bugfix: true, Evidence: []llm.NoteEvidence{{Flag: "bugfix", Quotes: []string{"Fixed a crash."}}}}, nil
	}}
	chat := &capture{}
	u := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u.Analyzer = an
	u.Once(ctx)
	if an.calls != 2 { // 0.9.0 is below the installed version: not analysed
		t.Fatalf("analysed %d releases", an.calls)
	}
	if len(chat.msgs) != 1 {
		t.Fatalf("messages: %+v", chat.msgs)
	}
	m := chat.msgs[0]
	if !strings.Contains(m.Title, "Security + feature + bug fix release") || !strings.Contains(m.Text, "Dark mode.") || !strings.Contains(m.Text, "release notes, read by the local AI") {
		t.Errorf("message: %+v", m)
	}
	// the stored result: model, hash, evidence
	rel, _ := st.Releases(ctx)
	var got store.ReleaseNote
	for _, n := range rel["acme/app"].Notes {
		if n.Version == "1.0.2" {
			got = n
		}
	}
	if got.State != store.NotesDone || got.Model != "fake-model" || got.Hash != store.NotesHash("Fixes CVE-2026-9 in the parser.\nNew: dark mode.") || len(got.Evidence) != 2 {
		t.Errorf("stored: %+v", got)
	}
	// same notes, a later round: no second analysis
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	u.Once(ctx)
	if an.calls != 2 {
		t.Errorf("same notes analysed again: %d calls", an.calls)
	}
	// changed notes: analysed again
	gh.rels[1].Body = "Fixed a crash and a leak."
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if an.calls != 3 {
		t.Errorf("changed notes: %d calls", an.calls)
	}
}

func TestUpdaterAnalyserFailureAndBudget(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.1.0", Body: "stuff"}}}
	chat := &capture{}
	an := &fakeAnalyzer{fn: func(string) (llm.NotesResult, error) { return llm.NotesResult{}, llm.ErrDeferred }}
	u := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u.Analyzer = an
	u.Once(ctx)
	// budget used up: the notice waits for the analysis, nothing is marked as failed
	if len(chat.msgs) != 0 || an.calls != 1 {
		t.Fatalf("deferred: msgs=%d calls=%d", len(chat.msgs), an.calls)
	}
	// the endpoint fails: the version number result is used and announced, labelled as such
	an.fn = func(string) (llm.NotesResult, error) { return llm.NotesResult{}, errors.New("llm: down") }
	u.Once(ctx)
	if len(chat.msgs) != 1 || !strings.Contains(chat.msgs[0].Text, "version number") || !strings.Contains(chat.msgs[0].Title, "Feature release") {
		t.Fatalf("fallback: %+v", chat.msgs)
	}
	// no retry before the retry time
	calls := an.calls
	u.Once(ctx)
	if an.calls != calls {
		t.Error("failed analysis retried too early")
	}
}

func TestReleasesWithoutAnalyzerKeepOldBehaviour(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.2.0", Body: "x"}}}
	chat := &capture{}
	updater(st, gh, clock, UpdateTarget{Name: "m", Sender: chat}).Once(ctx)
	if len(chat.msgs) != 1 || !strings.Contains(chat.msgs[0].Text, "notes are not analysed yet") {
		t.Fatalf("%+v", chat.msgs)
	}
	if rel, _ := st.Releases(ctx); len(rel["acme/app"].Notes) != 0 {
		t.Error("notes were queued without an analyser")
	}
}

func logCapture() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

func TestUpdaterLogsQueueAndAnalysis(t *testing.T) {
	ctx := context.Background()
	pol := detectPolicy
	pol.Apps = map[string]string{"acme/app": "acme/app"}
	st, clock := detectStore(t, pol, appSnap("h1", "acme/app", "1.0.0"))
	gh := &fakeRel{rels: []Release{{Tag: "1.0.2", Body: "a"}, {Tag: "1.0.1", Body: "b"}}}
	an := &fakeAnalyzer{fn: func(string) (llm.NotesResult, error) { return llm.NotesResult{Bugfix: true}, nil }}
	u := updater(st, gh, clock)
	u.Analyzer = an
	lg, buf := logCapture()
	u.Log = lg
	u.Once(ctx)
	out := buf.String()
	for _, want := range []string{"release notes queued", "notes=2", "repos=1", "release notes analysis", "analysed=2", "deferred=0", "failed=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// idle round: nothing queued, nothing analysed, no line
	buf.Reset()
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if strings.Contains(buf.String(), "release notes") {
		t.Errorf("idle round logged:\n%s", buf.String())
	}
	// deferred and failed counts
	gh.rels = []Release{{Tag: "1.0.4", Body: "c"}, {Tag: "1.0.3", Body: "d"}}
	an.fn = func(string) (llm.NotesResult, error) { return llm.NotesResult{}, llm.ErrDeferred }
	buf.Reset()
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if out := buf.String(); !strings.Contains(out, "analysed=0") || !strings.Contains(out, "deferred=2") {
		t.Errorf("deferred round:\n%s", out)
	}
	an.fn = func(string) (llm.NotesResult, error) { return llm.NotesResult{}, errors.New("down") }
	buf.Reset()
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if out := buf.String(); !strings.Contains(out, "failed=2") || strings.Contains(out, "release notes queued") {
		t.Errorf("failed round:\n%s", out)
	}
}

// Notes that were read only in part are no quiet bug fix release: the rest may hold a security fix.
func TestAssessCutNotesAreNotQuiet(t *testing.T) {
	n := done("1.0.1", Flags{Bugfix: true}, "", store.NoteEvidence{Flag: "bugfix", Quotes: []string{"q"}})
	n.Truncated = true
	a := Assess("1.0.0", "1.0.1", nil, []store.ReleaseNote{n})
	if !a.Notable() || len(a.Cut) != 1 || a.CutText() == "" {
		t.Fatalf("%+v", a)
	}
	n.Truncated = false
	if a = Assess("1.0.0", "1.0.1", nil, []store.ReleaseNote{n}); a.Notable() || a.CutText() != "" {
		t.Fatalf("%+v", a)
	}
}

func TestNotesToSyncMarksCutNotes(t *testing.T) {
	v, _ := ParseVersion("1.0.0")
	in := notesToSync([]Release{{Tag: "1.0.1", Body: strings.Repeat("x", llm.MaxNotesRunes+1)}}, "1.0.1", []Version{v})
	if len(in) != 1 || !in[0].Truncated {
		t.Fatalf("%d notes", len(in))
	}
	st, _ := detectStore(t, detectPolicy, appSnap("h1", "acme/app", "1.0.0"))
	ctx := context.Background()
	if _, err := st.SyncReleaseNotes(ctx, "acme/app", in); err != nil {
		t.Fatal(err)
	}
	got, err := st.ReleaseNotes(ctx)
	if err != nil || len(got["acme/app"]) != 1 || !got["acme/app"][0].Truncated {
		t.Fatalf("%+v %v", got, err)
	}
}
