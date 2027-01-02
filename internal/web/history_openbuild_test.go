package web

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/store"
)

type fakeEnsurer struct {
	calls atomic.Int32
	hold  chan struct{}
}

func (f *fakeEnsurer) EnsureHistOpen(ctx context.Context, sc store.Scope, end int64) error {
	f.calls.Add(1)
	select {
	case <-f.hold:
	case <-ctx.Done():
	}
	return nil
}

type nopWarn struct{}

func (nopWarn) Warn(string, ...any) {}

// A build that waits for the writer must not hold the request: the request goes on after histOpenWait, and
// requests that come while the build runs do not start a second one.
func TestHistOpenBuildDoesNotHoldRequests(t *testing.T) {
	f := &fakeEnsurer{hold: make(chan struct{})}
	var b histOpenBuilds
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.ensure(context.Background(), nopWarn{}, f, store.AllScope, 100)
		}()
	}
	wg.Wait()
	if d := time.Since(start); d > histOpenWait+time.Second {
		t.Errorf("5 requests took %v, want about %v", d, histOpenWait)
	}
	if n := f.calls.Load(); n != 1 {
		t.Errorf("%d builds started, want 1", n)
	}
	// The build ends: the next request finds nothing running, starts a new build and gets its result at once.
	close(f.hold)
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.mu.Lock()
		n := len(b.running)
		b.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the build never ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	s2 := time.Now()
	b.ensure(context.Background(), nopWarn{}, f, store.AllScope, 100)
	if d := time.Since(s2); d > 500*time.Millisecond {
		t.Errorf("a quick build held the request for %v", d)
	}
	if n := f.calls.Load(); n != 2 {
		t.Errorf("%d builds, want 2", n)
	}
}
