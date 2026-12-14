package vexrefresh

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func fake(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306
		t.Fatal(err)
	}
	return p
}

func TestRunSwapsInAndKeepsOldOnFailure(t *testing.T) {
	cache := t.TempDir()
	opts := Options{CacheDir: cache, VEX: vuln.VEXOptions{Enabled: true, Repo: true, RepoURLs: []string{"https://vex.example/hub"}}}
	// the fake takes --cache-dir from argv (the 6th word) and the config from $HOME
	good := fake(t, `test "$1 $2 $3" = "vex repo download" || exit 2
grep -q 'https://vex.example/hub' "$HOME/.trivy/vex/repository.yaml" || exit 3
mkdir -p "$6/vex/repositories/repo1" && echo '{}' > "$6/vex/repositories/repo1/index.json"`)
	opts.Binary = good
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "vex", "repositories", "repo1", "index.json")); err != nil {
		t.Fatal(err)
	}
	// a failing download keeps the old copy and leaves no temp dir
	opts.Binary = fake(t, `echo boom >&2; exit 1`)
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err %v", err)
	}
	// a download without a vex dir is an error as well
	opts.Binary = fake(t, `exit 0`)
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("empty download accepted")
	}
	if _, err := os.Stat(filepath.Join(cache, "vex", "repositories", "repo1", "index.json")); err != nil {
		t.Errorf("old copy lost: %v", err)
	}
	if ents, _ := filepath.Glob(filepath.Join(cache, tmpPrefix+"*")); len(ents) != 0 {
		t.Errorf("temp dirs left: %v", ents)
	}
	// a second good run replaces the copy
	opts.Binary = good
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "vex.old")); err == nil {
		t.Error("aside copy left")
	}
}

type memState struct {
	st  store.FeedState
	ok  bool
	now *time.Time
}

func (m *memState) syncClock(t time.Time) { m.now = &t }

func (m *memState) stamp() string {
	if m.now != nil {
		return m.now.UTC().Format(time.RFC3339Nano)
	}
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func (m *memState) VEXFeedState(context.Context) (store.FeedState, bool, error) {
	return m.st, m.ok, nil
}

func (m *memState) SaveVEXSuccess(context.Context) error {
	t := m.stamp()
	m.st, m.ok = store.FeedState{LastTry: t, LastOK: t}, true // Fails back to 0
	return nil
}

func (m *memState) SaveVEXFailure(_ context.Context, msg string) error {
	m.st.LastTry, m.st.Error, m.ok = m.stamp(), msg, true
	m.st.Fails++
	return nil
}

func TestRefresherSchedule(t *testing.T) {
	base := time.Now().UTC()
	at := func(d time.Duration) string { return base.Add(d).Format(time.RFC3339Nano) }
	cases := []struct {
		name    string
		state   store.FeedState
		known   bool
		now     time.Duration // after base
		fail    bool
		wantRun bool
		wantErr string // state error after the call
	}{
		{"never tried: runs", store.FeedState{}, false, 0, false, true, ""},
		{"never tried and fails: failure saved", store.FeedState{}, false, 0, true, true, "boom"},
		{"fresh success: waits", store.FeedState{LastTry: at(0), LastOK: at(0)}, true, 23 * time.Hour, false, false, ""},
		{"success older than interval: runs", store.FeedState{LastTry: at(0), LastOK: at(0)}, true, 25 * time.Hour, false, true, ""},
		{"1 failure, 4 min: waits", store.FeedState{LastTry: at(0), Error: "boom", Fails: 1}, true, 4 * time.Minute, false, false, "boom"},
		{"1 failure, 6 min: retries", store.FeedState{LastTry: at(0), Error: "boom", Fails: 1}, true, 6 * time.Minute, false, true, ""},
		{"2 failures, 9 min: waits", store.FeedState{LastTry: at(0), Error: "boom", Fails: 2}, true, 9 * time.Minute, false, false, "boom"},
		{"2 failures, 11 min: retries", store.FeedState{LastTry: at(0), Error: "boom", Fails: 2}, true, 11 * time.Minute, false, true, ""},
		{"many failures, 59 min: waits (cap 1 h)", store.FeedState{LastTry: at(0), Error: "boom", Fails: 9}, true, 59 * time.Minute, false, false, "boom"},
		{"many failures, 61 min: retries", store.FeedState{LastTry: at(0), Error: "boom", Fails: 9}, true, 61 * time.Minute, false, true, ""},
		{"failed again after the retry", store.FeedState{LastTry: at(0), Error: "boom", Fails: 1}, true, 6 * time.Minute, true, true, "boom"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ms := &memState{st: c.state, ok: c.known}
			ran := false
			r := &Refresher{State: ms, Interval: 24 * time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				Now: func() time.Time { return base.Add(c.now) },
				Download: func(context.Context, Options) error {
					ran = true
					if c.fail {
						return errors.New("boom")
					}
					return nil
				}}
			r.Once(context.Background())
			if ran != c.wantRun {
				t.Errorf("ran = %v, want %v", ran, c.wantRun)
			}
			if ms.st.Error != c.wantErr {
				t.Errorf("state error %q, want %q", ms.st.Error, c.wantErr)
			}
			if c.wantRun && !c.fail && ms.st.LastOK == "" {
				t.Error("success not saved")
			}
		})
	}
}

// A short interval wins over the one hour retry wait.
func TestRefresherShortInterval(t *testing.T) {
	base := time.Now().UTC()
	ms := &memState{st: store.FeedState{LastTry: base.Format(time.RFC3339Nano), Error: "boom"}, ok: true}
	ran := false
	r := &Refresher{State: ms, Interval: 10 * time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:      func() time.Time { return base.Add(11 * time.Minute) },
		Download: func(context.Context, Options) error { ran = true; return nil }}
	r.Once(context.Background())
	if !ran {
		t.Error("did not run after the short interval")
	}
}

func TestRetryDelay(t *testing.T) {
	want := []time.Duration{5 * time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour, time.Hour}
	for i, w := range want {
		if got := retryDelay(i); got != w {
			t.Errorf("retryDelay(%d) = %v, want %v", i, got, w)
		}
	}
}

// Failures in a row grow the wait; a success resets it.
func TestRefresherBackoffSequence(t *testing.T) {
	clock := time.Now().UTC()
	ms := &memState{}
	fail := true
	var runs []time.Time
	r := &Refresher{State: ms, Interval: 24 * time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return clock },
		Download: func(context.Context, Options) error {
			runs = append(runs, clock)
			if fail {
				return errors.New("boom")
			}
			return nil
		}}
	// the state saves use the wall clock; keep it in step with the fake clock
	start := clock
	for clock.Sub(start) < 3*time.Hour {
		ms.syncClock(clock)
		r.Once(context.Background())
		clock = clock.Add(time.Minute)
	}
	// tries at 0, 5, 15, 35, 75, 135 minutes
	want := []time.Duration{0, 5 * time.Minute, 15 * time.Minute, 35 * time.Minute, 75 * time.Minute, 135 * time.Minute}
	if len(runs) != len(want) {
		t.Fatalf("%d tries, want %d: %v", len(runs), len(want), runs)
	}
	for i, w := range want {
		if runs[i].Sub(start) != w {
			t.Errorf("try %d at %v, want %v", i, runs[i].Sub(start), w)
		}
	}
	fail = false
	ms.syncClock(clock)
	clock = clock.Add(time.Hour + time.Minute)
	r.Once(context.Background())
	if ms.st.Error != "" || ms.st.Fails != 0 || ms.st.LastOK == "" {
		t.Errorf("success did not reset: %+v", ms.st)
	}
}
