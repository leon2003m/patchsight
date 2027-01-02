package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

func TestStartDiagnostics(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Disabled (the default): no loop, nothing logged.
	if startDiagnostics(ctx, &config.Config{}, st, nil, log) {
		t.Fatal("loop started although diagnostics.log_snapshot is false")
	}
	if buf.Len() != 0 {
		t.Fatalf("disabled diagnostics logged: %s", buf.String())
	}

	// Enabled: started, and it announces itself loudly.
	cfg := &config.Config{Diagnostics: config.Diagnostics{LogSnapshot: true, Interval: config.Duration{Duration: time.Hour}, MaxFindingsPerHost: 5}}
	if !startDiagnostics(ctx, cfg, st, nil, log) {
		t.Fatal("loop not started")
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "diagnostics snapshot ON") {
		t.Fatalf("no warning at start: %s", buf.String())
	}
}

func TestRolloutAfterVerify(t *testing.T) {
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	broken := errors.New("audit chain broken at row 7")
	for _, tc := range []struct {
		name    string
		enabled bool
		verify  error
		want    bool
		fatal   bool
	}{
		{"intact chain, enabled", true, nil, true, false},
		{"intact chain, disabled in config", false, nil, false, false},
		{"broken chain disables", true, broken, false, false},
		{"broken chain, already disabled", false, broken, false, false},
		{"missing key is fatal", true, store.ErrAuditKeyMissing, false, true},
	} {
		got, err := rolloutAfterVerify(tc.enabled, tc.verify, log)
		if got != tc.want || (err != nil) != tc.fatal {
			t.Errorf("%s: enabled=%v err=%v, want %v fatal=%v", tc.name, got, err, tc.want, tc.fatal)
		}
	}
}

func TestTCPListenWarnings(t *testing.T) {
	cfg := &config.Config{Listen: "127.0.0.1:8080", StatusListen: "unix:/run/x/s.sock"}
	if w := tcpListenWarnings(cfg); len(w) != 1 || !strings.Contains(w[0], "listen is a TCP") {
		t.Errorf("%v", w)
	}
	cfg = &config.Config{Listen: "unix:/run/x/w.sock", StatusListen: "127.0.0.1:9"}
	cfg.MCP.Enabled, cfg.MCP.Listen = true, "127.0.0.1:8082"
	if w := tcpListenWarnings(cfg); len(w) != 2 {
		t.Errorf("%v", w)
	}
	cfg = &config.Config{Listen: "unix:/run/x/w.sock"}
	cfg.MCP.Listen = "127.0.0.1:8082" // MCP disabled: not listening
	if w := tcpListenWarnings(cfg); len(w) != 0 {
		t.Errorf("%v", w)
	}
}
