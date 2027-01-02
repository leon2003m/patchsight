package main

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func testGroup() *jobGroup {
	g := newJobGroup(slog.New(slog.NewTextHandler(io.Discard, nil)))
	g.restartDelay = 5 * time.Millisecond
	return g
}

func TestJobPanicRecoveredAndRunsAgain(t *testing.T) {
	g := testGroup()
	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int32
	second := make(chan struct{})
	g.Go(ctx, "boom", func(ctx context.Context) {
		if runs.Add(1) == 1 {
			panic("bad data")
		}
		close(second)
		<-ctx.Done()
	})
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not run again after the panic")
	}
	cancel()
	if left := g.Wait(5 * time.Second); left != nil {
		t.Fatalf("jobs left: %v", left)
	}
}

func TestJobWaitWaitsForJob(t *testing.T) {
	g := testGroup()
	ctx, cancel := context.WithCancel(context.Background())
	var finished atomic.Bool
	started := make(chan struct{})
	g.Go(ctx, "slowstop", func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		finished.Store(true)
	})
	<-started
	cancel()
	if left := g.Wait(5 * time.Second); left != nil {
		t.Fatalf("jobs left: %v", left)
	}
	if !finished.Load() {
		t.Fatal("Wait returned before the job finished")
	}
}

func TestJobWaitTimeoutDoesNotHang(t *testing.T) {
	g := testGroup()
	release := make(chan struct{})
	defer close(release)
	g.Go(context.Background(), "stuck", func(context.Context) { <-release })
	start := time.Now()
	left := g.Wait(50 * time.Millisecond)
	if len(left) != 1 || left[0] != "stuck" {
		t.Fatalf("left = %v, want [stuck]", left)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Wait did not honour the timeout")
	}
}

func TestGoJobWithoutGroupRecovers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	goJob(ctx, "nogroup", func(context.Context) { defer close(done); panic("x") })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not run")
	}
}
