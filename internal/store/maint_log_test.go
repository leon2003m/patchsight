package store

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

// A failing checkpoint is logged once, not on every run, and the log names the cause.
func TestCheckpointFailureLoggedOnce(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	old := maintLogger
	maintLogger = func() *slog.Logger {
		return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	defer func() { maintLogger = old }()

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.Checkpoint(context.Background())
	}
	out := buf.String()
	if n := strings.Count(out, "level=WARN"); n != 1 {
		t.Fatalf("want one warning for three failures, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "wal checkpoint failed") || !strings.Contains(out, "err=") {
		t.Errorf("warning lacks message or error:\n%s", out)
	}
}
