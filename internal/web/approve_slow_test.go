package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

// A slow Semaphore must not hold the approve request: the request answers with the redirect after
// startWait, the proposal shows "approved", and the background start records "started" when
// Semaphore answers at last.
func TestProposalApproveSlowSemaphoreDoesNotBlock(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("X-Semaphore-Task-Id", "77")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1",
		Packages:   []inventory.Package{{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"}},
		Upgradable: []inventory.Upgradable{{Name: "bash", Current: "5", Candidate: "6"}},
	}}); err != nil {
		t.Fatal(err)
	}
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: true, StartWait: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{srv: srv, h: srv.Handler(), st: st}
	p := withProposal(t, e)
	c, csrf := login(t, e)

	s := time.Now()
	w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c)
	if d := time.Since(s); d > 2*time.Second {
		t.Errorf("the request waited %v for a slow Semaphore", d)
	}
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != store.ProposalPath(p.ID)+"?done=approved-pending" {
		t.Fatalf("%d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	ctx := context.Background()
	if got, _, _, _ := st.GetProposal(ctx, p.ID); got.State != store.StateApproved {
		t.Fatalf("state while Semaphore is slow: %s, want approved", got.State)
	}
	if w := do(e, "GET", store.ProposalPath(p.ID), admin, nil); w.Code != 200 {
		t.Errorf("proposal page while the start runs: %d", w.Code)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, _, _, _ := st.GetProposal(ctx, p.ID)
		if got.State == store.StateStarted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the background start was never recorded: %s", got.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if as, _ := st.ListApprovals(ctx, 10); len(as) != 1 || as[0].Status != "started" || as[0].TaskID != 77 {
		t.Errorf("%+v", as)
	}
}

// A Semaphore that refuses after the request stopped waiting is recorded too: the proposal is failed, not stuck.
func TestProposalApproveSlowSemaphoreFailureIsRecorded(t *testing.T) {
	t.Parallel()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(fake.Close)
	e := setup(t, true)
	// a runner against the failing fake
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: e.st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.runner = rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: e.kill, MaxPerHour: 10})
	e.srv.startWait = 50 * time.Millisecond
	p := withProposal(t, e)
	c, csrf := login(t, e)
	w := do(e, "POST", "/proposals/1/approve", withOrigin(admin), url.Values{"csrf_token": {csrf}}, c)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, _, _, _ := e.st.GetProposal(ctx, p.ID)
		if got.State == store.StateFailed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the failed start was never recorded: %s", got.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
