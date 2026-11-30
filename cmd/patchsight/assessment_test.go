package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSweeper struct {
	n   atomic.Int32
	err error
}

func (f *fakeSweeper) SweepAssessments(context.Context) (int, error) {
	f.n.Add(1)
	return 0, f.err
}

func TestAssessmentSweepRunsNowAndPeriodicallyAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeSweeper{err: errors.New("boom")} // a failing sweep is retried, not fatal
	startAssessmentSweep(ctx, f, 5*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if f.n.Load() < 1 {
		t.Fatal("no sweep at start")
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if f.n.Load() < 3 {
		t.Fatalf("not periodic: %d sweeps", f.n.Load())
	}
	cancel()
	time.Sleep(20 * time.Millisecond)
	n := f.n.Load()
	time.Sleep(30 * time.Millisecond)
	if f.n.Load() != n {
		t.Error("sweep kept running after the context ended")
	}
}
