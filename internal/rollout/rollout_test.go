package rollout

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

func setup(t *testing.T, enabled bool, max int, now func() time.Time) (*Runner, string, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Semaphore-Task-Id", "1")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: srv.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: func(context.Context, string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	kill := filepath.Join(t.TempDir(), "KILL")
	return New(Options{Sem: sem, Enabled: enabled, KillSwitchPath: kill, MaxPerHour: max, Now: now}), kill, &calls
}

var vars = map[string]string{semaphore.VarHost: "web1"}

func TestKillSwitch(t *testing.T) {
	r, kill, calls := setup(t, true, 10, nil)
	ctx := context.Background()
	if _, err := r.Start(ctx, "os", vars); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kill, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if _, err := r.Start(ctx, "os", vars); !errors.Is(err, ErrKillSwitch) {
		t.Fatalf("want ErrKillSwitch, got %v", err)
	}
	if calls.Load() != before {
		t.Error("HTTP call made despite kill switch")
	}
	// Removing the file re-enables, no restart needed.
	if err := os.Remove(kill); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(ctx, "os", vars); err != nil {
		t.Fatal(err)
	}
}

func TestKillSwitchFailsClosedOnStatError(t *testing.T) {
	r, _, calls := setup(t, true, 10, nil)
	// A path below a regular file gives ENOTDIR, not ErrNotExist.
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	r.killPath = filepath.Join(f, "KILL")
	if _, err := r.Start(context.Background(), "os", vars); !errors.Is(err, ErrKillSwitch) {
		t.Fatalf("got %v", err)
	}
	if calls.Load() != 0 {
		t.Error("call made")
	}
}

func TestRateLimit(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	r, _, calls := setup(t, true, 2, now)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := r.Start(ctx, "os", vars); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Start(ctx, "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("want ErrRateLimit, got %v", err)
	}
	if calls.Load() != 2 {
		t.Errorf("calls=%d", calls.Load())
	}
	mu.Lock()
	clock = clock.Add(61 * time.Minute)
	mu.Unlock()
	if _, err := r.Start(ctx, "os", vars); err != nil {
		t.Fatalf("window should have expired: %v", err)
	}
}

func TestRateLimitSeededFromHistory(t *testing.T) {
	r, _, _ := setup(t, true, 1, nil)
	r.starts = []time.Time{time.Now().Add(-time.Minute)}
	if _, err := r.Start(context.Background(), "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("got %v", err)
	}
}

func TestZeroLimitBlocksAll(t *testing.T) {
	r, _, _ := setup(t, true, 0, nil)
	if _, err := r.Start(context.Background(), "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("got %v", err)
	}
}

func TestDisabledAndInvalid(t *testing.T) {
	off, _, _ := setup(t, false, 10, nil)
	if _, err := off.Start(context.Background(), "os", vars); !errors.Is(err, ErrDisabled) {
		t.Fatalf("got %v", err)
	}
	r, _, calls := setup(t, true, 10, nil)
	if _, err := r.Start(context.Background(), "evil", vars); err == nil {
		t.Fatal("unknown template accepted")
	}
	if calls.Load() != 0 {
		t.Error("call made")
	}
}

// A start that fails after the call may have reached Semaphore still counts
// toward the hourly limit after a restart (the attempt is in the audit log).
func TestFailedStartCountsAfterRestart(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: srv.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: func(context.Context, string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	kill := filepath.Join(t.TempDir(), "KILL")
	newRunner := func() *Runner {
		recent, err := st.StartAttemptTimes(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return New(Options{Sem: sem, Enabled: true, KillSwitchPath: kill, MaxPerHour: 1, RecentStarts: recent,
			Attempt: func(ctx context.Context, tenant string) error {
				return st.Audit(ctx, "system", store.ActionTaskStartAttempt, "", store.StartAttemptTenantParams(tenant))
			}})
	}
	if _, err := newRunner().Start(ctx, "os", vars); err == nil || errors.Is(err, ErrRateLimit) {
		t.Fatalf("first start should fail at Semaphore: %v", err)
	}
	if _, err := newRunner().Start(ctx, "os", vars); !errors.Is(err, ErrRateLimit) { // restart: new Runner
		t.Fatalf("failed attempt forgotten after restart: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("calls=%d", calls.Load())
	}
}

func TestPerTenantCap(t *testing.T) {
	r, _, _ := setup(t, true, 10, nil)
	r.perTenant = 2
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := r.StartForTenant(ctx, "a", "os", vars); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.StartForTenant(ctx, "a", "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("tenant a over its cap: %v", err)
	}
	if _, err := r.StartForTenant(ctx, "b", "os", vars); err != nil {
		t.Fatalf("tenant b blocked by a: %v", err)
	}
	// hosts without a tenant share one bucket
	for i := 0; i < 2; i++ {
		if _, err := r.StartForTenant(ctx, "", "os", vars); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.StartForTenant(ctx, "", "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("shared bucket over its cap: %v", err)
	}
}

func TestPerTenantCapSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: srv.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: func(context.Context, string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	kill := filepath.Join(t.TempDir(), "KILL")
	newRunner := func() *Runner {
		at, err := st.StartAttemptsSince(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		recent := []time.Time{}
		rt := map[string][]time.Time{}
		for _, a := range at {
			recent = append(recent, a.Time)
			rt[a.Tenant] = append(rt[a.Tenant], a.Time)
		}
		return New(Options{Sem: sem, Enabled: true, KillSwitchPath: kill, MaxPerHour: 100, MaxPerTenantPerHour: 1,
			RecentStarts: recent, RecentTenantStarts: rt,
			Attempt: func(ctx context.Context, tenant string) error {
				return st.Audit(ctx, "system", store.ActionTaskStartAttempt, "", store.StartAttemptTenantParams(tenant))
			}})
	}
	if _, err := newRunner().StartForTenant(ctx, "a", "os", vars); err == nil || errors.Is(err, ErrRateLimit) {
		t.Fatalf("first start should fail at Semaphore: %v", err)
	}
	if _, err := newRunner().StartForTenant(ctx, "a", "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("tenant cap forgotten after restart: %v", err)
	}
	if _, err := newRunner().StartForTenant(ctx, "b", "os", vars); errors.Is(err, ErrRateLimit) {
		t.Fatalf("tenant b blocked by a after restart: %v", err)
	}
}

// A start that waits for a slow Semaphore must not hold up the other starts, and the
// limit still counts the slow one.
func TestSlowStartDoesNotBlockOthersAndStillCounts(t *testing.T) {
	var n atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			<-release // the first call hangs
		}
		w.Header().Set("X-Semaphore-Task-Id", "1")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: srv.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: func(context.Context, string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 2})
	ctx := context.Background()
	first := make(chan error, 1)
	go func() { _, err := r.Start(ctx, "os", vars); first <- err }()
	for n.Load() == 0 { // the first start is in the HTTP call now
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 1)
	go func() { _, err := r.Start(ctx, "os", vars); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a second start waited for the slow first one")
	}
	// two starts are counted (one is still running): the third is over the limit
	if _, err := r.Start(ctx, "os", vars); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("want ErrRateLimit, got %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
