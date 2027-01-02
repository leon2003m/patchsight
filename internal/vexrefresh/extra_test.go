package vexrefresh

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// errState fails on the calls named in its flags.
type errState struct {
	memState
	readErr, okErr, failErr error
	failMsg                 string
}

func (e *errState) VEXFeedState(ctx context.Context) (store.FeedState, bool, error) {
	if e.readErr != nil {
		return store.FeedState{}, false, e.readErr
	}
	return e.memState.VEXFeedState(ctx)
}
func (e *errState) SaveVEXSuccess(context.Context) error { return e.okErr }
func (e *errState) SaveVEXFailure(_ context.Context, msg string) error {
	e.failMsg = msg
	return e.failErr
}

func logTo(buf *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(buf, nil)) }

func TestOnceStateReadErrorSkipsDownload(t *testing.T) {
	var buf bytes.Buffer
	ran := false
	r := &Refresher{State: &errState{readErr: errors.New("db gone")}, Interval: time.Hour, Log: logTo(&buf),
		Download: func(context.Context, Options) error { ran = true; return nil }}
	r.Once(context.Background())
	if ran {
		t.Error("download ran although the state could not be read")
	}
	if !strings.Contains(buf.String(), "read vex repository state") {
		t.Errorf("log: %s", buf.String())
	}
}

// A cancelled context is a shutdown, not a failed download: no failure is saved and nothing is logged as error.
func TestOnceCancelledDownloadSavesNothing(t *testing.T) {
	var buf bytes.Buffer
	es := &errState{}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Refresher{State: es, Interval: time.Hour, Log: logTo(&buf),
		Download: func(context.Context, Options) error { cancel(); return context.Canceled }}
	r.Once(ctx)
	if es.failMsg != "" || buf.Len() != 0 {
		t.Errorf("failure saved (%q) or logged (%s) on shutdown", es.failMsg, buf.String())
	}
}

func TestOnceFailureMessageIsOneLineAndSaveErrorsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	es := &errState{failErr: errors.New("save failed"), okErr: errors.New("save ok failed")}
	fail := true
	r := &Refresher{State: es, Interval: time.Hour, Log: logTo(&buf),
		Download: func(context.Context, Options) error {
			if fail {
				return errors.New("line one\nline two\x00")
			}
			return nil
		}}
	r.Once(context.Background())
	if strings.ContainsAny(es.failMsg, "\n\x00") || !strings.Contains(es.failMsg, "line one") {
		t.Errorf("saved message %q", es.failMsg)
	}
	if !strings.Contains(buf.String(), "save vex repository failure") {
		t.Errorf("log: %s", buf.String())
	}
	buf.Reset()
	fail = false
	r.Once(context.Background())
	if !strings.Contains(buf.String(), "save vex repository state") {
		t.Errorf("log: %s", buf.String())
	}
}

// An unreadable LastTry never blocks the refresh forever.
func TestOnceUnparsableLastTryRuns(t *testing.T) {
	ran := false
	ms := &memState{st: store.FeedState{LastTry: "garbage", LastOK: "garbage"}, ok: true}
	r := &Refresher{State: ms, Interval: 24 * time.Hour, Log: logTo(&bytes.Buffer{}),
		Download: func(context.Context, Options) error { ran = true; return nil }}
	r.Once(context.Background())
	if !ran {
		t.Error("an unparsable LastTry must count as 'due'")
	}
}

func TestRefresherNowDefaultsToClock(t *testing.T) {
	before := time.Now()
	if got := (&Refresher{}).now(); got.Before(before) || got.After(time.Now()) {
		t.Errorf("now = %v", got)
	}
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := (&Refresher{Now: func() time.Time { return fixed }}).now(); !got.Equal(fixed) {
		t.Errorf("now = %v", got)
	}
}

func TestLoopRunsAtOnceAndStops(t *testing.T) {
	runs := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	r := &Refresher{State: &memState{}, Interval: time.Hour, Log: logTo(&bytes.Buffer{}),
		Download: func(context.Context, Options) error { runs <- struct{}{}; return nil }}
	done := make(chan struct{})
	go func() { r.Loop(ctx); close(done) }()
	select {
	case <-runs:
	case <-time.After(5 * time.Second):
		t.Fatal("Loop did not check at once")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Loop did not stop on cancel")
	}
}

func TestSwap(t *testing.T) {
	write := func(dir, content string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(dir string) string {
		b, err := os.ReadFile(filepath.Join(dir, "f"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	root := t.TempDir()
	live, nu := filepath.Join(root, "vex"), filepath.Join(root, "new")

	// no live copy yet: the new one is renamed in
	write(nu, "first")
	if err := swap(live, nu); err != nil || read(live) != "first" {
		t.Fatalf("first swap: %v", err)
	}
	// live exists, and a stale .old from a crashed run is in the way
	write(live+".old", "stale")
	write(nu, "second")
	if err := swap(live, nu); err != nil || read(live) != "second" {
		t.Fatalf("second swap: %v", err)
	}
	if _, err := os.Stat(live + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Error("aside copy left behind")
	}
	// the new dir is missing: the old copy must be rolled back into place
	if err := swap(live, filepath.Join(root, "does-not-exist")); err == nil {
		t.Fatal("swap with a missing new dir must fail")
	}
	if read(live) != "second" {
		t.Error("old copy lost after a failed swap")
	}
}

func TestCleanStaleOnlyRemovesTmpDirs(t *testing.T) {
	cache := t.TempDir()
	for _, d := range []string{tmpPrefix + "a", tmpPrefix + "b", "vex", "other"} {
		if err := os.MkdirAll(filepath.Join(cache, d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cleanStale(cache)
	ents, _ := os.ReadDir(cache)
	var left []string
	for _, e := range ents {
		left = append(left, e.Name())
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{"other", "vex"}) {
		t.Errorf("left: %v", left)
	}
	cleanStale(filepath.Join(cache, "missing")) // must not panic
}

func TestCleanEnv(t *testing.T) {
	in := []string{"PATH=/bin", "HOME=/x", "TMPDIR=/t", "XDG_CACHE_HOME=/c", "TRIVY_CACHE_DIR=/d", "TRIVYX=keep", "HOMEWORK=keep", "NOEQUALS", "LANG=C"}
	want := []string{"PATH=/bin", "TRIVYX=keep", "HOMEWORK=keep", "NOEQUALS", "LANG=C"}
	if got := cleanEnv(in); !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
	if cleanEnv(nil) != nil {
		t.Error("nil in, nil out")
	}
}

func TestNonEmptyDir(t *testing.T) {
	d := t.TempDir()
	if nonEmptyDir(d) || nonEmptyDir(filepath.Join(d, "missing")) {
		t.Error("empty or missing dir is not non-empty")
	}
	if err := os.WriteFile(filepath.Join(d, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !nonEmptyDir(d) {
		t.Error("dir with a file is non-empty")
	}
}
