package rollout

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

func TestRunnerAccessors(t *testing.T) {
	on, _, _ := setup(t, true, 5, nil)
	off, _, _ := setup(t, false, 5, nil)
	if !on.Enabled() || off.Enabled() {
		t.Error("Enabled does not follow the option")
	}
	ctx := context.Background()
	if err := on.Validate(ctx, "os", vars); err != nil {
		t.Errorf("valid request: %v", err)
	}
	if err := on.Validate(ctx, "nope", vars); err == nil {
		t.Error("unknown template must be rejected")
	}
	if err := on.Validate(ctx, "os", map[string]string{semaphore.VarHost: "bad host!"}); err == nil {
		t.Error("invalid host must be rejected")
	}
	if ts := on.Templates(); len(ts) != 1 || ts[0].Name != "os" {
		t.Errorf("%+v", ts)
	}
	if len(on.Stacks()) != 0 {
		t.Errorf("%v", on.Stacks())
	}
	// no template id configured: no link
	if u := on.TaskURL("os", 5); u != "" {
		t.Errorf("TaskURL = %q", u)
	}
}

// A failing attempt record must stop the start before any HTTP call: the attempt
// is the durable count the rate limit relies on.
func TestAttemptRecordFailureBlocksStart(t *testing.T) {
	r, _, calls := setup(t, true, 5, nil)
	boom := errors.New("db down")
	var tenants []string
	r.attempt = func(_ context.Context, tenant string) error { tenants = append(tenants, tenant); return boom }
	_, err := r.StartForTenant(context.Background(), "t1", "os", vars)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "record start attempt") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 0 {
		t.Error("HTTP call made although the attempt was not recorded")
	}
	if len(tenants) != 1 || tenants[0] != "t1" {
		t.Errorf("tenants %v", tenants)
	}
	// the failed attempt is not counted against the limit
	r.attempt = nil
	if _, err := r.StartForTenant(context.Background(), "t1", "os", vars); err != nil {
		t.Errorf("start after failed record: %v", err)
	}
}

type errListStore struct{ fakeStore }

func (*errListStore) ListStartedApprovals(context.Context) ([]store.Approval, error) {
	return nil, errors.New("list failed")
}

type errFinishStore struct{ fakeStore }

func (e *errFinishStore) FinishApproval(_ context.Context, _ string, id int64, _ string, _ int, _ string) error {
	e.finished[id] = "attempted"
	return errors.New("finish failed")
}

func TestPollerStoreErrors(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var asked atomic.Int32
	src := countingStatus{n: &asked}
	(&Poller{Sem: src, Store: &errListStore{fakeStore{finished: map[int64]string{}}}, Log: log}).Once(context.Background())
	if asked.Load() != 0 {
		t.Error("status read although the list failed")
	}
	// a finish error on one approval must not stop the others
	fs := &errFinishStore{fakeStore{finished: map[int64]string{}, pending: []store.Approval{{ID: 1, TaskID: 1}, {ID: 2, TaskID: 2}}}}
	(&Poller{Sem: src, Store: fs, Log: log}).Once(context.Background())
	if len(fs.finished) != 2 {
		t.Errorf("finished %v", fs.finished)
	}
}

type countingStatus struct{ n *atomic.Int32 }

func (c countingStatus) TaskStatus(context.Context, int) (string, error) {
	c.n.Add(1)
	return "success", nil
}

// Without MaxAge the limit is 24h: an unreadable approval of 23h stays, one of 25h is closed.
func TestPollerDefaultMaxAge(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	fs := &fakeStore{finished: map[int64]string{}, pending: []store.Approval{
		{ID: 1, TaskID: 1, CreatedAt: now.Add(-23 * time.Hour).Format(time.RFC3339Nano)},
		{ID: 2, TaskID: 2, CreatedAt: now.Add(-25 * time.Hour).Format(time.RFC3339Nano)},
	}}
	boom := errors.New("x")
	p := &Poller{Sem: fakeStatus{1: {err: boom}, 2: {err: boom}}, Store: fs, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	p.Once(context.Background())
	if len(fs.finished) != 1 || fs.finished[2] != "unknown" {
		t.Fatalf("%v", fs.finished)
	}
}

func TestPollerRunPollsAndStops(t *testing.T) {
	var asked atomic.Int32
	fs := &fakeStore{finished: map[int64]string{}, pending: []store.Approval{{ID: 1, TaskID: 1}}}
	p := &Poller{Sem: countingStatus{n: &asked}, Store: fs, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.After(5 * time.Second)
	for asked.Load() < 3 { // the first poll runs at once, later ones on the ticker
		select {
		case <-deadline:
			t.Fatal("Run did not poll repeatedly")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}
