package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

type fakeIntegrity struct {
	ran      []string
	bad      map[string][]string
	recorded map[string][]string
}

func (f *fakeIntegrity) VerifyFamily(_ context.Context, fam string) ([]string, error) {
	f.ran = append(f.ran, fam)
	return f.bad[fam], nil
}

func (f *fakeIntegrity) VerifyAggregatesOnCopy(_ context.Context, _ string) ([]string, error) {
	f.ran = append(f.ran, store.CheckAggregates)
	return f.bad[store.CheckAggregates], nil
}

func (f *fakeIntegrity) RecordCheck(fam string, bad []string) {
	if f.recorded == nil {
		f.recorded = map[string][]string{}
	}
	f.recorded[fam] = bad
}

// Rollups run once a UTC day, the aggregates (on a copy) once a UTC week from 03:00; a failure is
// recorded for the banner and the status API, a clean run clears it.
func TestIntegrityJobSchedule(t *testing.T) {
	f := &fakeIntegrity{bad: map[string][]string{store.CheckRollups: {"host-a"}}}
	clock := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC) // a Monday
	j := &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	count := func(fam string) int {
		n := 0
		for _, r := range f.ran {
			if r == fam {
				n++
			}
		}
		return n
	}
	for i := 0; i < 30; i++ { // 30 hours
		j.tick(context.Background())
		clock = clock.Add(time.Hour)
	}
	if count(store.CheckRollups) != 2 {
		t.Errorf("rollups ran %d times in 30 hours, want 2 (one per UTC day)", count(store.CheckRollups))
	}
	if count(store.CheckAggregates) != 1 {
		t.Errorf("aggregates ran %d times, want 1 (the first tick of the week from 03:00)", count(store.CheckAggregates))
	}
	if len(f.recorded[store.CheckRollups]) != 1 || len(f.recorded[store.CheckAggregates]) != 0 {
		t.Errorf("recorded %v", f.recorded)
	}
	clock = clock.Add(7 * 24 * time.Hour)
	j.tick(context.Background())
	if count(store.CheckAggregates) != 2 {
		t.Errorf("the next week did not run the aggregates again: %d", count(store.CheckAggregates))
	}
	f.bad[store.CheckRollups] = nil
	clock = clock.Add(24 * time.Hour)
	j.tick(context.Background())
	if len(f.recorded[store.CheckRollups]) != 0 {
		t.Errorf("a clean run did not clear the result: %v", f.recorded[store.CheckRollups])
	}
}

// The start-up run counts for its day and week: the ticks after it in the same day do not run
// the checks again.
func TestIntegrityStartupKeys(t *testing.T) {
	f := &fakeIntegrity{}
	clock := time.Date(2026, 11, 30, 21, 18, 0, 0, time.UTC)
	j := &integrityJob{r: f, w: f, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	j.startup(context.Background())
	for i := 0; i < 2; i++ { // 22:18, 23:18
		clock = clock.Add(time.Hour)
		j.tick(context.Background())
	}
	if len(f.ran) != 2 {
		t.Fatalf("ran %v, want only the two start-up runs", f.ran)
	}
	clock = clock.Add(time.Hour) // next UTC day: the rollups run again
	j.tick(context.Background())
	if len(f.ran) != 3 || f.ran[2] != store.CheckRollups {
		t.Errorf("next day ran %v, want one more rollups run", f.ran)
	}
}

// patchsight -verify: exit 0 on a consistent database, 1 with the violations listed on a broken one,
// and the live database is not changed.
func TestVerifyAllExitCodes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	w, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ro, err := store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ro.SetHistory(store.HistoryOptions{Enabled: true})
	var out, errw bytes.Buffer
	if code := verifyAll(context.Background(), ro, dir, &out, &errw); code != 0 || !strings.Contains(out.String(), "history: ok") ||
		!strings.Contains(out.String(), "aggregates: ok") || !strings.Contains(out.String(), "rollups: ok") {
		t.Fatalf("consistent database: code %d\n%s%s", code, out.String(), errw.String())
	}
	// a daily row of a host that does not exist is a violation of the history check
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n) VALUES (1, 999, 0, 0, 0, 0, 1)`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	if code := verifyAll(context.Background(), ro, dir, &out, &errw); code != 1 || !strings.Contains(out.String(), "unknown host_id") {
		t.Fatalf("broken database: code %d\n%s%s", code, out.String(), errw.String())
	}
}

// patchsight -verify -db FILE needs no config file, and a missing file is exit code 2.
func TestRunVerifyWithDatabaseFlag(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	w, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var out, errw bytes.Buffer
	if code := runVerify("/nonexistent/config.toml", path, dir, &out, &errw); code != 0 || !strings.Contains(out.String(), "rollups: ok") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := runVerify("/nonexistent/config.toml", filepath.Join(dir, "missing.db"), dir, &out, &errw); code != 2 {
		t.Fatalf("missing database: code %d", code)
	}
}
