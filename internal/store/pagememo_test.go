package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPageMemoSingleFlightAndTTL(t *testing.T) {
	// serial: TTL and sleep based: it must not compete with parallel tests
	p := &pageMemo{ttl: 150 * time.Millisecond, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	var calls atomic.Int32
	release := make(chan struct{})
	fn := func(context.Context) (int, error) { calls.Add(1); <-release; return 7, nil }
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, err := memoDo(context.Background(), p, "k", fn); err != nil || v != 7 {
				t.Errorf("got %d, %v", v, err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("5 callers ran the read %d times", calls.Load())
	}
	if _, err := memoDo(context.Background(), p, "k", fn); err != nil || calls.Load() != 1 {
		t.Fatalf("kept answer not used: %d calls, %v", calls.Load(), err)
	}
	time.Sleep(800 * time.Millisecond)
	if _, err := memoDo(context.Background(), p, "k", fn); err != nil || calls.Load() != 2 {
		t.Fatalf("old answer not read again: %d calls, %v", calls.Load(), err)
	}
}

// A caller that goes away stops waiting at once, and the computation goes on for the next one.
func TestPageMemoAbandonedCallerDoesNotStopTheRead(t *testing.T) {
	// serial: TTL and sleep based: it must not compete with parallel tests
	p := &pageMemo{ttl: time.Minute, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	release := make(chan struct{})
	fn := func(ctx context.Context) (int, error) {
		select {
		case <-release:
			return 1, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := memoDo(ctx, p, "k", fn); done <- err }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("abandoned caller: %v", err)
	}
	close(release)
	if v, err := memoDo(context.Background(), p, "k", fn); err != nil || v != 1 {
		t.Fatalf("next caller: %d, %v", v, err)
	}
}

func TestPageMemoFailureIsNotKept(t *testing.T) {
	// serial: TTL and sleep based: it must not compete with parallel tests
	p := &pageMemo{ttl: time.Minute, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	n := 0
	fn := func(context.Context) (int, error) {
		n++
		if n == 1 {
			return 0, errors.New("boom")
		}
		return 5, nil
	}
	if _, err := memoDo(context.Background(), p, "k", fn); err == nil {
		t.Fatal("no error")
	}
	if v, err := memoDo(context.Background(), p, "k", fn); err != nil || v != 5 {
		t.Fatalf("after failure: %d, %v", v, err)
	}
}

// An answer that is a little too old is served at once while the new one is computed.
func TestPageMemoServesTheOldAnswerWhileRefreshing(t *testing.T) {
	// serial: TTL and sleep based: it must not compete with parallel tests
	p := &pageMemo{ttl: 50 * time.Millisecond, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	var n atomic.Int32
	release := make(chan struct{})
	fn := func(context.Context) (int, error) {
		i := int(n.Add(1))
		if i > 1 {
			<-release
		}
		return i, nil
	}
	if v, _ := memoDo(context.Background(), p, "k", fn); v != 1 {
		t.Fatalf("first: %d", v)
	}
	time.Sleep(80 * time.Millisecond) // older than ttl, younger than 5 ttl
	t0 := time.Now()
	for range 3 { // all served from the old answer while the refresh waits
		if v, err := memoDo(context.Background(), p, "k", fn); err != nil || v != 1 {
			t.Fatalf("old answer: %d, %v", v, err)
		}
	}
	if time.Since(t0) > 40*time.Millisecond {
		t.Fatalf("waited for the refresh: %v", time.Since(t0))
	}
	close(release)
	time.Sleep(30 * time.Millisecond)
	if v, _ := memoDo(context.Background(), p, "k", fn); v != 2 {
		t.Fatalf("after the refresh: %d", v)
	}
	if n.Load() != 2 {
		t.Fatalf("reads: %d", n.Load())
	}
}

// An old answer of another type (a key reused for a different T) is not served: the caller waits for the new value.
func TestPageMemoDoesNotServeAnOldAnswerOfAnotherType(t *testing.T) {
	t.Parallel()
	p := &pageMemo{ttl: time.Minute, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
	ctx := context.Background()
	done := make(chan struct{})
	close(done)
	p.m["k"] = &memoEntry{done: done, val: 7, at: time.Now().Add(-p.ttl - time.Second)} // old, but within the stale factor
	release := make(chan struct{})
	slow := func(context.Context) (string, error) { <-release; return "new", nil }
	got := make(chan string, 2)
	call := func() {
		v, err := memoDo(ctx, p, "k", slow)
		if err != nil {
			v = err.Error()
		}
		got <- v
	}
	go call() // finds the old entry and starts the new read
	for running := false; !running; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		running = p.m["k"].prev != nil
		p.mu.Unlock()
	}
	go call() // finds the running read with the old answer behind it
	select {
	case v := <-got:
		t.Fatalf("answered %q before the new value was there", v)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for i := 0; i < 2; i++ {
		if v := <-got; v != "new" {
			t.Errorf("got %q", v)
		}
	}
}
