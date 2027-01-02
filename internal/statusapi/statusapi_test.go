package statusapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

type fakeSrc struct {
	hs  []store.HostStatus
	err error
}

func (f fakeSrc) HostStatus(context.Context) ([]store.HostStatus, error) { return f.hs, f.err }

var fixed = func() time.Time { return time.Date(2026, 11, 8, 10, 0, 0, 0, time.UTC) }

func do(h http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func TestMethodAndPath(t *testing.T) {
	h := Handler(fakeSrc{}, Health{}, fixed)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := do(h, m, "/api/v1/status"); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	for _, p := range []string{"/", "/api/v1/status/", "/api/v1/other", "/api/v2/status", "/hosts"} {
		if w := do(h, "GET", p); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := do(Handler(fakeSrc{err: errors.New("db path /secret")}, Health{}, fixed), "GET", "/api/v1/status")
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("error case: %d %q", w.Code, w.Body.String())
	}
}

func TestTenantRenderRequiresScopedSource(t *testing.T) {
	body, status := render(context.Background(), fakeSrc{}, Health{}, fixed, "tenant-1")
	if status != http.StatusInternalServerError || string(body) != "internal error" {
		t.Fatalf("render = %q, %d; want internal error, 500", body, status)
	}
}

func TestShapeUnknownAndKnown(t *testing.T) {
	yes := true
	two := 2
	h := Handler(fakeSrc{hs: []store.HostStatus{
		{Name: "new", ScanState: store.ScanNever, CoverageState: store.StateUnknown},
		{Name: "web1", ScanState: store.ScanOK, LastScanOK: time.Date(2026, 11, 8, 9, 0, 0, 0, time.UTC),
			Findings: &store.Severities{Critical: 2, High: 1}, ActNow: &two, OpenProposals: 1, AwaitingApproval: 1,
			VerifiedFixed7d: 3, RebootRequired: &yes, CoverageState: store.StateOK,
			Coverage: store.Coverage{OriginState: store.StateOK, FilesState: store.StateOK, ProcsState: store.StateOK, UnmanagedFiles: 4}},
	}}, Health{}, fixed)
	w := do(h, "GET", "/api/v1/status")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	var got struct {
		Version     int                          `json:"version"`
		GeneratedAt string                       `json:"generated_at"`
		Hosts       []map[string]json.RawMessage `json:"hosts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.GeneratedAt != "2026-11-08T10:00:00Z" || len(got.Hosts) != 2 {
		t.Fatalf("%+v", got)
	}
	n, k := got.Hosts[0], got.Hosts[1]
	for _, f := range []string{"last_scan_ok", "findings", "reboot_required", "not_covered"} {
		if string(n[f]) != "null" {
			t.Errorf("unknown host %s = %s, want null", f, n[f])
		}
	}
	if string(n["scan_state"]) != `"never"` || string(n["coverage_state"]) != `"unknown"` {
		t.Errorf("%s %s", n["scan_state"], n["coverage_state"])
	}
	if string(k["findings"]) != `{"critical":2,"high":1,"medium":0,"low":0,"unknown":0,"act_now":2}` ||
		string(k["last_scan_ok"]) != `"2026-11-08T09:00:00Z"` || string(k["not_covered"]) != "4" ||
		string(k["verified_fixed_7d"]) != "3" || string(k["reboot_required"]) != "true" {
		t.Errorf("%s", w.Body.String())
	}
}

// Real store with CVE IDs, package names, titles and AI text: none may leak.
func TestNoSensitiveLeak(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "web1", ZabbixID: "1",
		Packages: []inventory.Package{{Name: "supersecretpkg", Version: "1"}},
		Origin:   &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "glpi-agent", Version: "1", Origin: "Docker"}}},
		Files:    &inventory.Result[string]{Items: []string{"/opt/hidden-app"}}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Pkg: "supersecretpkg", Installed: "1", VulnID: "CVE-2099-12345", Severity: "CRITICAL",
		FixedVersion: "2", Status: "affected", Title: "secret title", URL: "https://example.invalid/x"}
	if err := s.SaveScan(ctx, "web1", "h", "db", []store.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncProposals(ctx, "web1", ""); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.ListProposals(ctx, 5)
	if len(ps) != 1 {
		t.Fatalf("want a proposal: %+v", ps)
	}
	if err := s.SetProposalAISummary(ctx, ps[0].ID, ps[0].TargetHash, "AI says patch supersecretpkg"); err != nil {
		t.Fatal(err)
	}
	body := do(Handler(s, Health{}, fixed), "GET", "/api/v1/status").Body.String()
	for _, bad := range []string{"CVE-", "supersecretpkg", "secret title", "example.invalid", "AI says", "glpi-agent", "hidden-app", "http"} {
		if strings.Contains(body, bad) {
			t.Errorf("leaked %q in %s", bad, body)
		}
	}
	if !strings.Contains(body, `"critical":1`) || !strings.Contains(body, `"awaiting_approval":1`) {
		t.Errorf("counts missing: %s", body)
	}
}

// slowSrc is a source that can be made slow or broken, and counts its reads.
type slowSrc struct {
	mu    sync.Mutex
	hs    []store.HostStatus
	err   error
	block chan struct{} // when set, HostStatus waits for it to be closed
	reads atomic.Int32
}

func (f *slowSrc) set(hs []store.HostStatus, err error, block chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hs, f.err, f.block = hs, err, block
}

func (f *slowSrc) HostStatus(ctx context.Context) ([]store.HostStatus, error) {
	f.reads.Add(1)
	f.mu.Lock()
	hs, err, block := f.hs, f.err, f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return hs, err
}

func TestSnapshotRequestsNeverWaitForTheDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &slowSrc{hs: []store.HostStatus{{Name: "web1", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}}
	h := HandlerSnapshot(ctx, 20*time.Millisecond, 0, src, Health{}, fixed, nil)
	if w := do(h, "GET", "/api/v1/status"); w.Code != 200 || !strings.Contains(w.Body.String(), `"web1"`) {
		t.Fatalf("first request: %d %s", w.Code, w.Body.String())
	}
	// The database now hangs: the next builds of the loop block, the requests still answer at once
	// with the last snapshot.
	block := make(chan struct{})
	src.set(src.hs, nil, block)
	time.Sleep(100 * time.Millisecond)
	reads := src.reads.Load()
	start := time.Now()
	for i := 0; i < 50; i++ {
		if w := do(h, "GET", "/api/v1/status"); w.Code != 200 || !strings.Contains(w.Body.String(), `"web1"`) {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("50 requests took %v while the database hangs", d)
	}
	if n := src.reads.Load(); n > reads+1 {
		t.Errorf("requests read the database: %d reads, was %d", n, reads)
	}
	close(block)
}

func TestSnapshotFollowsTheDataAndKeepsTheLastGoodOne(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &slowSrc{hs: []store.HostStatus{{Name: "old", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}}
	h := HandlerSnapshot(ctx, 20*time.Millisecond, 0, src, Health{}, fixed, nil)
	do(h, "GET", "/api/v1/status")
	src.set([]store.HostStatus{{Name: "new", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}, nil, nil)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(do(h, "GET", "/api/v1/status").Body.String(), `"new"`) {
		if time.Now().After(deadline) {
			t.Fatal("the loop never built the new data")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A build error keeps the last good snapshot.
	src.set(nil, errors.New("db gone"), nil)
	time.Sleep(100 * time.Millisecond)
	w := do(h, "GET", "/api/v1/status")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"new"`) {
		t.Errorf("after a build error: %d %s", w.Code, w.Body.String())
	}
}

func TestSnapshotFirstRequestErrorAndTenantAndMethod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := HandlerSnapshot(ctx, time.Hour, 0, &slowSrc{err: errors.New("db path /secret")}, Health{}, fixed, []string{"a"})
	if w := do(h, "GET", "/api/v1/status"); w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("first request with a broken database: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/v1/status"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/status/tenant/b"); w.Code != http.StatusNotFound {
		t.Errorf("unknown tenant: %d", w.Code)
	}
	// slowSrc is no ScopedSource: the tenant endpoint answers 404, as without the snapshot.
	if w := do(h, "GET", "/api/v1/status/tenant/a"); w.Code != http.StatusNotFound {
		t.Errorf("tenant without a scoped source: %d", w.Code)
	}
}
