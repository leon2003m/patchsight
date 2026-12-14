package logonce

import (
	"context"
	"log/slog"
	"sync"
	"testing"
)

// recorder keeps "LEVEL message" of every record.
type recorder struct {
	mu   *sync.Mutex
	rows *[]string
}

func newRecorder() (*slog.Logger, func() []string) {
	r := recorder{&sync.Mutex{}, &[]string{}}
	return slog.New(r), func() []string {
		r.mu.Lock()
		defer r.mu.Unlock()
		out := *r.rows
		*r.rows = nil
		return out
	}
}

func (recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r recorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.rows = append(*r.rows, rec.Level.String()+" "+rec.Message)
	return nil
}
func (r recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r recorder) WithGroup(string) slog.Handler      { return r }

func eq(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestWarnOnceDebugOnRepeatWarnAfterRecovery(t *testing.T) {
	var tr Tracker
	log, take := newRecorder()
	tr.Warn(log, "a", "m", "host", "h")
	eq(t, take(), "WARN m")
	tr.EndCycle(log)
	eq(t, take())
	tr.Warn(log, "a", "m", "host", "h")
	eq(t, take(), "DEBUG m")
	tr.EndCycle(log)
	tr.EndCycle(log) // not reported in this cycle: over
	eq(t, take(), "INFO m: recovered")
	tr.Warn(log, "a", "m", "host", "h")
	eq(t, take(), "WARN m")
}

func TestGoneKeysDoNotStay(t *testing.T) {
	var tr Tracker
	log, _ := newRecorder()
	for _, k := range []string{"a", "b", "c"} {
		tr.Warn(log, k, "m")
	}
	tr.EndCycle(log)
	tr.EndCycle(log)
	if len(tr.seen) != 0 {
		t.Fatalf("%d entries leaked", len(tr.seen))
	}
}

func TestConcurrent(t *testing.T) {
	var tr Tracker
	log, _ := newRecorder()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				tr.Warn(log, string(rune('a'+i)), "m")
				tr.EndCycle(log)
			}
		}()
	}
	wg.Wait()
}
