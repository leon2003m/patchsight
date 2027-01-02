package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/llm"
	"patchsight/internal/store"
)

func extractStore(t *testing.T, ids ...string) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "h1", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	var fs []store.Finding
	for i, id := range ids {
		fs = append(fs, store.Finding{Pkg: "p" + string(rune('a'+i)), Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", Title: "t", Description: "text of " + id})
	}
	if err := st.SaveScan(ctx, "h1", "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	return st
}

type fakeExtractor struct {
	calls atomic.Int32
	fn    func(id string) ([]llm.Precondition, error)
}

func (f *fakeExtractor) Extract(_ context.Context, id, _, _ string) ([]llm.Precondition, error) {
	f.calls.Add(1)
	return f.fn(id)
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestExtractionPassCachesAndBoundsWork(t *testing.T) {
	st := extractStore(t, "CVE-1", "CVE-2", "CVE-3", "CVE-4")
	ex := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) {
		return []llm.Precondition{{Fact: "a.b", Question: "q?", Safe: "false"}}, nil
	}}
	c, f, _ := extractionPass(context.Background(), st, ex, 3, time.Second, quiet)
	if c != 3 || f != 0 || ex.calls.Load() != 3 {
		t.Fatalf("cached %d failed %d calls %d: the per-pass cap must hold", c, f, ex.calls.Load())
	}
	c, _, _ = extractionPass(context.Background(), st, ex, 3, time.Second, quiet)
	if c != 1 || ex.calls.Load() != 4 {
		t.Fatalf("second pass: cached %d calls %d", c, ex.calls.Load())
	}
	c, _, _ = extractionPass(context.Background(), st, ex, 3, time.Second, quiet)
	if c != 0 || ex.calls.Load() != 4 {
		t.Errorf("a cached CVE was asked again: %d calls", ex.calls.Load())
	}
	m, err := st.SuggestionsScoped(context.Background(), store.AllScope, "h1")
	if err != nil || len(m) != 4 || len(m["CVE-1"].Questions) != 1 {
		t.Errorf("%+v %v", m, err)
	}
}

func TestExtractionPassFailuresAreCachedAndEndThePass(t *testing.T) {
	st := extractStore(t, "CVE-1", "CVE-2", "CVE-3")
	ex := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) { return nil, errors.New("llm: request: down") }}
	c, f, _ := extractionPass(context.Background(), st, ex, 5, time.Second, quiet)
	if c != 0 || f != extractMaxFailures || ex.calls.Load() != int32(extractMaxFailures) {
		t.Fatalf("endpoint down: cached %d failed %d calls %d (the pass must stop)", c, f, ex.calls.Load())
	}
	// the failed ones wait for their backoff, the third is next
	if _, f, _ = extractionPass(context.Background(), st, ex, 5, time.Second, quiet); f != 1 {
		t.Errorf("failed ones were retried at once: failed %d", f)
	}
	stats, _ := st.ExtractionStats(context.Background())
	if stats.Failed != 3 || stats.LastError != "llm: request: down" {
		t.Errorf("%+v", stats)
	}
}

func TestExtractionPassInvalidResultIsAFailure(t *testing.T) {
	st := extractStore(t, "CVE-1")
	ex := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) {
		return []llm.Precondition{{Fact: "BAD KEY", Question: "q?", Safe: "false"}}, nil // the store refuses it too
	}}
	if c, f, _ := extractionPass(context.Background(), st, ex, 5, time.Second, quiet); c != 0 || f != 1 {
		t.Errorf("cached %d failed %d", c, f)
	}
	if m, _ := st.SuggestionsScoped(context.Background(), store.AllScope, "h1"); len(m) != 0 {
		t.Errorf("an invalid result is used: %+v", m)
	}
}

func TestExtractionPassStopsOnShutdown(t *testing.T) {
	st := extractStore(t, "CVE-1", "CVE-2")
	ctx, cancel := context.WithCancel(context.Background())
	ex := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) { cancel(); return nil, context.Canceled }}
	c, f, _ := extractionPass(ctx, st, ex, 5, time.Second, quiet)
	if c != 0 || f != 0 || ex.calls.Load() != 1 {
		t.Errorf("cached %d failed %d calls %d", c, f, ex.calls.Load())
	}
	if s, _ := st.ExtractionStats(context.Background()); s.Failed != 0 {
		t.Errorf("shutdown cached a failure")
	}
}

func TestExtractionDisabledStartsNothingAndAsksNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	st := extractStore(t, "CVE-1")
	cfg := &config.Config{LLM: config.LLM{Enabled: false, URL: srv.URL, Model: "m", Timeout: config.Duration{Duration: time.Second}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if started, err := startExtraction(ctx, cfg, st, st, quiet); started || err != nil {
		t.Fatalf("started=%v err=%v", started, err)
	}
	if ex, err := newExtractor(cfg.LLM); ex != nil || err != nil {
		t.Errorf("extractor with [llm] disabled: %v %v", ex, err)
	}
	if hits.Load() != 0 {
		t.Error("network call with [llm] disabled")
	}
}

func TestExtractionThroughFakeEndpoint(t *testing.T) {
	var bodies atomic.Int32
	good := `{"preconditions":[{"fact":"gitlab.public_repos","question":"Does this GitLab have public repositories?","safe":"false"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies.Add(1)
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := good
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]string{"role": "assistant", "content": out}}}})
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	st := extractStore(t, "CVE-1")
	ex, err := newExtractor(config.LLM{Enabled: true, URL: srv.URL, Model: "m", Timeout: config.Duration{Duration: 2 * time.Second}})
	if err != nil || ex == nil {
		t.Fatal(err)
	}
	if c, f, _ := extractionPass(context.Background(), st, ex, 5, 2*time.Second, quiet); c != 1 || f != 0 {
		t.Fatalf("cached %d failed %d", c, f)
	}
	m, _ := st.SuggestionsScoped(context.Background(), store.AllScope, "h1")
	if q := m["CVE-1"].Questions; len(q) != 1 || q[0].Fact != "gitlab.public_repos" {
		t.Errorf("%+v", m["CVE-1"])
	}
	// the endpoint going away: a new CVE stays pending, existing results stay
	srv.Close()
	if err := st.SaveScan(context.Background(), "h1", "y", "db", []store.Finding{
		{Pkg: "pa", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Description: "text of CVE-1"},
		{Pkg: "pb", Installed: "1", VulnID: "CVE-2", Severity: "HIGH", Status: "affected", Description: "text of CVE-2"}}); err != nil {
		t.Fatal(err)
	}
	if c, f, off := extractionPass(context.Background(), st, ex, 5, time.Second, quiet); c != 0 || f != 0 || !off {
		t.Errorf("endpoint down: cached %d failed %d offline %v", c, f, off)
	}
	if m, _ := st.SuggestionsScoped(context.Background(), store.AllScope, "h1"); m["CVE-1"] == nil {
		t.Error("an endpoint outage dropped a cached result")
	}
}

func TestExtractionPassDeferredEndsPassWithoutFailure(t *testing.T) {
	st := extractStore(t, "CVE-1", "CVE-2", "CVE-3")
	ex := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) {
		return nil, fmt.Errorf("wrapped: %w", llm.ErrDeferred)
	}}
	c, f, _ := extractionPass(context.Background(), st, ex, 5, time.Second, quiet)
	if c != 0 || f != 0 || ex.calls.Load() != 1 {
		t.Fatalf("cached %d failed %d calls %d: a deferred request must end the pass", c, f, ex.calls.Load())
	}
	stats, _ := st.ExtractionStats(context.Background())
	if stats.Failed != 0 {
		t.Errorf("a failure was saved for a deferred request: %+v", stats)
	}
	ex2 := &fakeExtractor{fn: func(string) ([]llm.Precondition, error) { return nil, nil }}
	if c, _, _ := extractionPass(context.Background(), st, ex2, 5, time.Second, quiet); c != 3 {
		t.Errorf("deferred CVEs must be asked again later, cached %d", c)
	}
}

// A gateway without a backend answers 404: nothing is saved as failed, the pass ends after one call,
// one INFO line is logged, and the CVEs are extracted when the backend is back.
func TestExtractionPassAIOffline(t *testing.T) {
	var hits atomic.Int32
	var up atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if !up.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"preconditions\":[]}"}}]}`))
	}))
	defer srv.Close()
	st := extractStore(t, "CVE-1", "CVE-2", "CVE-3")
	ex, err := newExtractor(config.LLM{Enabled: true, URL: srv.URL, Model: "m", Timeout: config.Duration{Duration: 2 * time.Second}})
	if err != nil || ex == nil {
		t.Fatal(err)
	}
	var out strings.Builder
	log := slog.New(slog.NewTextHandler(&out, nil))
	c, f, off := extractionPass(context.Background(), st, ex, 5, 2*time.Second, log)
	if c != 0 || f != 0 || !off || hits.Load() != 1 {
		t.Fatalf("cached %d failed %d offline %v calls %d", c, f, off, hits.Load())
	}
	if l := out.String(); strings.Count(l, "\n") != 1 || !strings.Contains(l, "level=INFO") || !strings.Contains(l, "AI offline, extraction paused") {
		t.Errorf("log: %q", l)
	}
	s, err := st.ExtractionStats(context.Background())
	if err != nil || s.Failed != 0 || s.Pending != 3 || s.OfflineAt == "" || s.OfflineSince == "" {
		t.Errorf("%+v %v", s, err)
	}
	up.Store(true)
	if c, f, off := extractionPass(context.Background(), st, ex, 5, 2*time.Second, log); c != 3 || f != 0 || off {
		t.Errorf("backend back: cached %d failed %d offline %v", c, f, off)
	}
}
