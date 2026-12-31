package mcpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"testing"
	"time"

	"patchsight/internal/store"
)

// samplePeakHeap samples the runtime every millisecond until the returned function
// is called. It returns the highest live heap that a GC marked ("/gc/heap/live") and
// the highest HeapInuse (live data plus garbage not yet freed).
func samplePeakHeap() func() (live, inuse uint64) {
	done, res := make(chan struct{}), make(chan [2]uint64)
	go func() {
		smp := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/memory/classes/heap/objects:bytes"}}
		var mx [2]uint64
		read := func() {
			metrics.Read(smp)
			for i := range smp {
				if smp[i].Value.Kind() == metrics.KindUint64 {
					mx[i] = max(mx[i], smp[i].Value.Uint64())
				}
			}
		}
		for {
			select {
			case <-done:
				read()
				res <- mx
				return
			case <-time.After(time.Millisecond):
				read()
			}
		}
	}()
	return func() (uint64, uint64) { close(done); r := <-res; return r[0], r[1] }
}

// TestPerfFixActionsFleet times list_fix_actions cold on a reused fixture database
// (PW_PERF_DB=<file>, for example the 200-host fleet of internal/web/perf_test.go).
func TestPerfFixActionsFleet(t *testing.T) {
	path := os.Getenv("PW_PERF_DB")
	if path == "" {
		t.Skip("set PW_PERF_DB to a fleet database")
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetParkDays(30)
	var rd Store = st
	if n, _ := strconv.Atoi(os.Getenv("PW_PERF_POOL")); n > 0 { // the production setup: a read pool of n connections
		pool, err := store.OpenReadPool(st, n)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		rd = pool
	}
	hs, err := st.ListHosts(t.Context())
	if err != nil || len(hs) < 4 {
		t.Fatalf("hosts: %v", err)
	}
	type tc struct {
		name string
		sc   store.Scope
		args map[string]any
	}
	all := []string{"do_now", "matters", "background"}
	cases := []tc{
		{"all", store.AllScope, map[string]any{"limit": 200, "bucket": all}},
		{"t1", store.TenantScope("t1"), map[string]any{"limit": 200, "bucket": all}},
		{"host", store.AllScope, map[string]any{"limit": 200, "bucket": all, "host": hs[3].Name}},
		{"all-default-buckets", store.AllScope, map[string]any{}},
	}
	for _, c := range cases {
		if only := os.Getenv("PW_PERF_CASE"); only != "" && only != c.name {
			continue
		}
		reps, _ := strconv.Atoi(os.Getenv("PW_PERF_REPS")) // PW_PERF_REPS=n repeats the cold call n times (each on a new server)
		for rep := 0; rep < max(1, reps); rep++ {
			h, err := Handler(Options{Store: rd, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				Identify: func(*http.Request) (Caller, int) { return Caller{Name: "perf", Scope: c.sc}, 0 }})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			call := func(args map[string]any) (string, time.Duration) {
				body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "list_fix_actions", "arguments": args}})
				req, _ := http.NewRequest("POST", srv.URL+Path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				start := time.Now()
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				d := time.Since(start)
				var r struct {
					Result struct {
						IsError           bool
						StructuredContent struct {
							Actions    []any  `json:"actions"`
							Total      int    `json:"total"`
							NextCursor string `json:"next_cursor"`
						} `json:"structuredContent"`
					}
				}
				if json.Unmarshal(b, &r) != nil || r.Result.IsError {
					t.Fatalf("%s: %.300s", c.name, b)
				}
				t.Logf("PERF %-20s actions=%d total=%d", c.name, len(r.Result.StructuredContent.Actions), r.Result.StructuredContent.Total)
				return r.Result.StructuredContent.NextCursor, d
			}
			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			stop := samplePeakHeap()
			cur, d := call(c.args)
			live, inuse := stop()
			runtime.ReadMemStats(&m1)
			runtime.GC()
			var m2 runtime.MemStats
			runtime.ReadMemStats(&m2)
			t.Logf("PERF %-20s cold first page %s, allocated %d MiB, peak live heap %d MiB (marked at a GC), peak heap in use %d MiB, retained after GC %d MiB",
				c.name, d.Round(time.Millisecond), (m1.TotalAlloc-m0.TotalAlloc)>>20, live>>20, inuse>>20, (int64(m2.HeapAlloc)-int64(m0.HeapAlloc))>>20)
			if cur != "" {
				a2 := map[string]any{}
				for k, v := range c.args {
					a2[k] = v
				}
				a2["cursor"] = cur
				_, d = call(a2)
				t.Logf("PERF %-20s follow-up page %s", c.name, d.Round(time.Millisecond))
			}
			srv.Close()
		}
	}
}
