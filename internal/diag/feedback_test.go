package diag

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestFeedbackRecord(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	fixture(t, s, 3)
	snap := func() string {
		var buf bytes.Buffer
		sn := &Snapshotter{Store: s, Log: slog.New(slog.NewTextHandler(&buf, nil)), MaxFindings: 5, Now: func() time.Time { return fixedNow }}
		if err := sn.Snapshot(ctx); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	if strings.Contains(snap(), "diag_kind=feedback") {
		t.Error("a feedback record without feedback")
	}
	ps, err := s.ListProposals(ctx, 10)
	if err != nil || len(ps) == 0 {
		t.Fatalf("no proposal: %v", err)
	}
	for _, c := range []struct{ v, r string }{{"wrong_rank", "SECRET REASON TEXT"}, {"wrong_rank", "x"}, {"ok", ""}} {
		if _, err := s.AddFeedbackScoped(ctx, store.AllScope, "a@x", ps[0].ID, c.v, c.r); err != nil {
			t.Fatal(err)
		}
	}
	out := snap()
	if strings.Contains(out, "SECRET REASON TEXT") {
		t.Error("feedback text in the diagnostics")
	}
	lines := byKind(strings.Split(strings.TrimSpace(out), "\n"), "feedback")
	if len(lines) != 1 || !strings.Contains(lines[0], "total=3") || !strings.Contains(lines[0], "wrong_rank=2") ||
		!strings.Contains(lines[0], "not_applicable=0") || !strings.Contains(lines[0], "ok=1") {
		t.Errorf("record: %v", lines)
	}
}
