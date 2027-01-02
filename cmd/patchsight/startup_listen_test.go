package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

// The start-up jobs that clean up after a switched-off feature can take minutes after an upgrade.
// They must not hold back the HTTP listener: with the single write connection busy (a slow job
// simulated by a held write transaction), the start functions must still return at once.
func TestStartupCleanupDoesNotBlockListen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	held, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = st.HoldWriteForTest(ctx, held, release)
	}()
	<-held

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		cfg := &config.Config{} // every feed, vendor source and advisory function off: each one cleans up its data
		startExploit(ctx, cfg, st, st, func() {}, log)
		startVendor(ctx, cfg, st, log)
		if err := startAdvisories(ctx, cfg, st, log); err != nil {
			t.Errorf("startAdvisories: %v", err)
		}
	}()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("a start-up function waited for the busy writer: the listener would not open")
	}
	close(release)
	<-done
}
