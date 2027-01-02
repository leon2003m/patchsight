package statusapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"patchsight/internal/scalegen"
	"patchsight/internal/store"
)

// TestPerfStatusSnapshotScale times GET /api/v1/status through HandlerSnapshot, wired as the app wires it
// (read pool, snapshot loop), while a writer commits scans. Variables as in TestPerfStatusScale.
func TestPerfStatusSnapshotScale(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a database built by pw-scalegen")
	}
	var m scalegen.Meta
	b, err := os.ReadFile(p + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	rp, err := store.OpenReadPool(st, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	health := Health{Refresh: rp.RefreshState, Check: rp.CheckResult, AuditOK: rp.AuditVerifiedOK}
	h := HandlerSnapshot(ctx, 2*time.Second, 0, rp, health, nil, nil)
	t0 := time.Now()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
	t.Logf("first request (builds): %s code %d bytes %d", time.Since(t0), w.Code, w.Body.Len())
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		n := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			fs := slices.Clone(m.BigHostScan)
			if n++; n%2 == 1 {
				for i := 0; i < len(fs); i += 10 {
					fs[i].Severity, fs[i].FixedVersion = "LOW", ""
				}
			}
			if len(fs) > 0 {
				_ = st.SaveScan(ctx, m.BigHost, "r", "db1", fs)
			}
		}
	}()
	var ds []time.Duration
	for i := 0; i < 60; i++ {
		time.Sleep(250 * time.Millisecond)
		t0 := time.Now()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
		ds = append(ds, time.Since(t0))
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
	}
	close(stop)
	<-done
	slices.Sort(ds)
	t.Logf("warm under writes: p50 %s p95 %s max %s", ds[len(ds)/2], ds[len(ds)*95/100], ds[len(ds)-1])
}
