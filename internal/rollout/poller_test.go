package rollout

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

type fakeStatus map[int]struct {
	st  string
	err error
}

func (f fakeStatus) TaskStatus(_ context.Context, id int) (string, error) {
	return f[id].st, f[id].err
}

type fakeStore struct {
	pending  []store.Approval
	finished map[int64]string
}

func (f *fakeStore) ListStartedApprovals(context.Context) ([]store.Approval, error) {
	return f.pending, nil
}
func (f *fakeStore) FinishApproval(_ context.Context, _ string, id int64, status string, _ int, _ string) error {
	f.finished[id] = status
	return nil
}

func TestPollerOnce(t *testing.T) {
	fs := &fakeStore{finished: map[int64]string{}, pending: []store.Approval{
		{ID: 1, TaskID: 11}, {ID: 2, TaskID: 12}, {ID: 3, TaskID: 13}, {ID: 4, TaskID: 14}, {ID: 5, TaskID: 15},
	}}
	src := fakeStatus{
		11: {st: "success"}, 12: {st: "running"}, 13: {st: "error"},
		14: {err: errors.New("boom")}, 15: {err: semaphore.ErrTaskNotFound},
	}
	p := &Poller{Sem: src, Store: fs, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.Once(context.Background())
	want := map[int64]string{1: "success", 3: "error", 5: "lost"}
	if len(fs.finished) != len(want) {
		t.Fatalf("finished: %v", fs.finished)
	}
	for k, v := range want {
		if fs.finished[k] != v {
			t.Errorf("approval %d: %q want %q", k, fs.finished[k], v)
		}
	}
}

func TestPollerUnreadableExpires(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	fs := &fakeStore{finished: map[int64]string{}, pending: []store.Approval{
		{ID: 1, TaskID: 11, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339Nano)},
		{ID: 2, TaskID: 12, CreatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339Nano)},
		{ID: 3, TaskID: 13, CreatedAt: "garbage"},
	}}
	boom := errors.New("403")
	src := fakeStatus{11: {err: boom}, 12: {err: boom}, 13: {err: boom}}
	p := &Poller{Sem: src, Store: fs, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MaxAge: time.Hour, Now: func() time.Time { return now }}
	p.Once(context.Background())
	if len(fs.finished) != 1 || fs.finished[1] != "unknown" {
		t.Fatalf("finished: %v", fs.finished)
	}
}
