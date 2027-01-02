package store

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"patchsight/internal/logonce"
)

// The best-effort fallbacks keep their old results (no error) and now leave a log line.
// The test swaps the package-wide logger, so it does not run in parallel.
func TestBestEffortFallbacksLogAndKeepResult(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	var buf bytes.Buffer
	oldLog := softLog
	softLog = func() *slog.Logger {
		return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	t.Cleanup(func() { softLog = oldLog; softWarn = softWarnZero() })
	softWarn = softWarnZero()
	s := open(t)
	ctx := context.Background()

	hx(t, s, `INSERT INTO history_state(k,v) VALUES (?,?)`, checkRunKey("fam"), "not-a-number|x")
	if _, ok, err := s.LastCheckRun(ctx, "fam"); err != nil || ok {
		t.Fatalf("LastCheckRun: ok=%v err=%v, want not-run without error", ok, err)
	}

	hx(t, s, `INSERT INTO digest_state(k,v) VALUES ('try_chat','garbage')`)
	if d, err := s.DigestTry(ctx, "chat"); err != nil || d != (DigestTry{}) {
		t.Fatalf("DigestTry: %+v err=%v, want zero value without error", d, err)
	}

	hx(t, s, `INSERT INTO history_state(k,v) VALUES ('some_marker','xyz')`)
	if n, err := histStateInt64(ctx, s.db, "some_marker"); err != nil || n != 0 {
		t.Fatalf("histStateInt64: %d err=%v, want 0 without error", n, err)
	}

	hx(t, s, `INSERT INTO notify_backoff(target,fails,next_at,updated_at) VALUES ('t',3,'not a time','')`)
	before := s.now()
	fails, next, err := s.NotifyBackoff(ctx, "t")
	if err != nil || fails != 3 || next.Before(before.Add(-time.Second)) {
		t.Fatalf("NotifyBackoff: fails=%d next=%v err=%v", fails, next, err)
	}

	out := buf.String()
	for _, want := range []string{"check-run marker is unreadable", "digest retry state is unreadable", "not a number", "notify backoff time is unreadable"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
}

// A memo key reused for another result type is an error, not a panic.
func TestMemoTypeMismatchIsAnError(t *testing.T) {
	t.Parallel()
	p := &pageMemo{ttl: time.Minute, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	ctx := context.Background()
	if v, err := memoDo(ctx, p, "k", func(context.Context) (int, error) { return 7, nil }); err != nil || v != 7 {
		t.Fatalf("first: %v %v", v, err)
	}
	if _, err := memoDo(ctx, p, "k", func(context.Context) (string, error) { return "x", nil }); err == nil {
		t.Fatal("want an error for a key that holds another type")
	}
}

func softWarnZero() (t logonce.Tracker) { return }
