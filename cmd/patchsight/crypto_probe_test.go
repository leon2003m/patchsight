package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

// The network probe connects to hosts, so it starts only with an explicit network_probe = true.
func TestStartCryptoProbeOnlyWhenAsked(t *testing.T) {
	f, tr := false, true
	for _, c := range []struct {
		name  string
		probe *bool
		want  int
	}{{"not set", nil, 0}, {"false", &f, 0}, {"true", &tr, 1}} {
		t.Run(c.name, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			jobs := newJobGroup(log)
			ctx, cancel := context.WithCancel(withJobs(context.Background(), jobs))
			defer func() {
				cancel()
				jobs.wg.Wait()
			}()
			cfg := &config.Config{Crypto: config.Crypto{Enabled: true, NetworkProbe: c.probe}}
			if err := startCrypto(ctx, cfg, st, st, log); err != nil {
				t.Fatal(err)
			}
			jobs.mu.Lock()
			defer jobs.mu.Unlock()
			if got := jobs.running["crypto-scanner"]; got != c.want {
				t.Errorf("crypto-scanner jobs: %d, want %d", got, c.want)
			}
		})
	}
}
