package main

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"patchsight/internal/store"
)

func TestOpenReadOnlyRetry(t *testing.T) {
	oa, ow, oo := roOpenAttempts, roOpenWait, roOpen
	t.Cleanup(func() { roOpenAttempts, roOpenWait, roOpen = oa, ow, oo })
	roOpenAttempts, roOpenWait = 3, time.Millisecond
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	calls := 0
	roOpen = func(string) (*store.Store, error) {
		calls++
		if calls < 3 {
			return nil, errors.New("open database read-only failed")
		}
		return &store.Store{}, nil
	}
	if st, err := openReadOnlyRetry("x", log); err != nil || st == nil || calls != 3 {
		t.Fatalf("succeeds on the last attempt: st=%v err=%v calls=%d", st, err, calls)
	}

	calls = 0
	roOpen = func(string) (*store.Store, error) { calls++; return nil, errors.New("nope") }
	if _, err := openReadOnlyRetry("x", log); err == nil || err.Error() != "nope" || calls != 3 {
		t.Fatalf("gives up after the attempts: err=%v calls=%d", err, calls)
	}
}
