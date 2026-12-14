package store

import (
	"context"
	"testing"
	"time"
)

func TestReleaseNotesQueueAndCache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	in := []NoteInput{{Version: "v1.1.0", Notes: "Fixes CVE-1"}, {Version: "v1.0.1", Notes: ""}}
	if _, err := s.SyncReleaseNotes(ctx, "o/r", in); err != nil {
		t.Fatal(err)
	}
	p, err := s.PendingReleaseNotes(ctx, 10, at)
	if err != nil || len(p) != 1 || p[0].Version != "v1.1.0" || p[0].Notes != "Fixes CVE-1" {
		t.Fatalf("queue: %+v %v", p, err)
	}
	res := ReleaseNote{Security: true, Summary: "s", Model: "m", Evidence: []NoteEvidence{{Flag: "security", Quotes: []string{"Fixes CVE-1"}}}}
	if err := s.SaveNotesAnalysis(ctx, "o/r", "v1.1.0", p[0].Hash, res, at); err != nil {
		t.Fatal(err)
	}
	// same notes again: the result stays, nothing is queued
	if _, err := s.SyncReleaseNotes(ctx, "o/r", in); err != nil {
		t.Fatal(err)
	}
	if p, _ = s.PendingReleaseNotes(ctx, 10, at); len(p) != 0 {
		t.Fatalf("analysed again: %+v", p)
	}
	all, _ := s.ReleaseNotes(ctx)
	got := map[string]ReleaseNote{}
	for _, n := range all["o/r"] {
		got[n.Version] = n
	}
	if n := got["v1.1.0"]; n.State != NotesDone || !n.Security || n.Model != "m" || len(n.Evidence) != 1 || n.Evidence[0].Quotes[0] != "Fixes CVE-1" {
		t.Fatalf("stored: %+v", n)
	}
	if got["v1.0.1"].State != NotesNone {
		t.Fatalf("no notes: %+v", got["v1.0.1"])
	}
	// changed notes: the result is reset and queued again
	in[0].Notes = "Fixes CVE-1 and adds a feature"
	if _, err := s.SyncReleaseNotes(ctx, "o/r", in); err != nil {
		t.Fatal(err)
	}
	p, _ = s.PendingReleaseNotes(ctx, 10, at)
	if len(p) != 1 {
		t.Fatalf("changed notes not queued: %+v", p)
	}
	// a result for the old hash is ignored
	old := NotesHash("Fixes CVE-1")
	_ = s.SaveNotesAnalysis(ctx, "o/r", "v1.1.0", old, res, at)
	if all, _ = s.ReleaseNotes(ctx); all["o/r"][1].State != NotesPending && all["o/r"][0].State != NotesPending {
		t.Fatal("stale result was stored")
	}
	// a failed try delays the retry
	if err := s.MarkNotesTry(ctx, "o/r", "v1.1.0", p[0].Hash, at); err != nil {
		t.Fatal(err)
	}
	if q, _ := s.PendingReleaseNotes(ctx, 10, at.Add(-time.Minute)); len(q) != 0 {
		t.Fatal("retried too early")
	}
	if q, _ := s.PendingReleaseNotes(ctx, 10, at.Add(time.Minute)); len(q) != 1 {
		t.Fatal("not retried later")
	}
}
