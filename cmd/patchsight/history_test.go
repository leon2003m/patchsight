package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"patchsight/internal/store"
)

type fakeHistory struct {
	snap, prune, verify, sweep int
	bad                        []string
	order                      []string
	backfill                   chan struct{}
	pruned                     chan struct{} // closed by the first PruneHistory (the first run is in the background)
}

func (f *fakeHistory) HistoryBackfillLives(context.Context) error {
	if f.backfill != nil {
		close(f.backfill)
	}
	return nil
}
func (f *fakeHistory) HistoryBackfillImages(context.Context) error    { return nil }
func (f *fakeHistory) HistoryBackfillPastFixes(context.Context) error { return nil }
func (f *fakeHistory) HistorySweepGone(context.Context) (int, error) {
	f.sweep++
	f.order = append(f.order, "sweep")
	return 0, nil
}

func (f *fakeHistory) HistoryHealDeploys(context.Context) (int, error) {
	f.order = append(f.order, "heal")
	return 0, nil
}

func (f *fakeHistory) SnapshotDaily(context.Context) (bool, error) { f.snap++; return true, nil }
func (f *fakeHistory) PruneHistory(context.Context) (store.HistoryPruned, error) {
	f.prune++
	f.order = append(f.order, "prune")
	if f.pruned != nil && f.prune == 1 {
		close(f.pruned)
	}
	return store.HistoryPruned{}, nil
}
func (f *fakeHistory) VerifyHistory(context.Context) ([]string, error) { f.verify++; return f.bad, nil }

func TestHistoryJobMaintenanceOncePerDay(t *testing.T) {
	f := &fakeHistory{bad: []string{"x: 1"}}
	clock := time.Date(2026, 11, 19, 1, 0, 0, 0, time.UTC)
	j := &historyJob{st: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	for i := 0; i < 5; i++ {
		j.tick(context.Background())
		clock = clock.Add(time.Hour)
	}
	if len(f.order) != 3 || f.order[0] != "sweep" || f.order[1] != "prune" || f.order[2] != "heal" {
		t.Fatalf("order must be sweep, prune, heal (heal before the check): %v", f.order)
	}
	if f.snap != 5 || f.prune != 1 || f.verify != 1 || f.sweep != 1 {
		t.Fatalf("same day: snap %d prune %d verify %d", f.snap, f.prune, f.verify)
	}
	clock = clock.Add(24 * time.Hour)
	j.tick(context.Background())
	if f.prune != 2 || f.verify != 2 || f.sweep != 2 {
		t.Fatalf("next day: prune %d verify %d", f.prune, f.verify)
	}
}

func TestHistoryJobsDisabledStartsNothing(t *testing.T) {
	f := &fakeHistory{}
	startHistoryJobs(context.Background(), false, f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if f.snap+f.prune+f.verify+f.sweep != 0 {
		t.Fatal("disabled history ran a job")
	}
}

func TestHistoryJobsEnabledRunsBackfillInBackground(t *testing.T) {
	f := &fakeHistory{backfill: make(chan struct{}), pruned: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startHistoryJobs(ctx, true, f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	select {
	case <-f.backfill:
	case <-time.After(5 * time.Second):
		t.Fatal("backfill did not run")
	}
	select {
	case <-f.pruned:
	case <-time.After(5 * time.Second):
		t.Fatal("first run did not finish")
	}
	if f.sweep != 1 || f.snap != 1 {
		t.Fatalf("first tick: sweep %d snap %d", f.sweep, f.snap)
	}
}
