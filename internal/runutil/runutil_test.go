package runutil

import (
	"context"
	"testing"
	"time"
)

func TestEveryCallsNowThenOnTick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Every(ctx, 5*time.Millisecond, func(context.Context) {
			n++
			if n == 3 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Every did not stop after cancel")
	}
	if n != 3 {
		t.Errorf("calls = %d, want 3", n)
	}
}

func TestEveryStopsWhenContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n := 0
	Every(ctx, time.Hour, func(context.Context) { n++ })
	if n != 1 {
		t.Errorf("calls = %d, want the one immediate call", n)
	}
}

func TestTailKeepsTheLastBytes(t *testing.T) {
	tl := &Tail{Max: 5}
	for _, w := range []string{"ab", "cd", "efg"} {
		if n, err := tl.Write([]byte(w)); n != len(w) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", w, n, err)
		}
	}
	if got := tl.String(); got != "cdefg" {
		t.Errorf("String() = %q, want %q", got, "cdefg")
	}
}
