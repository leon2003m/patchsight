package statusapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// fleetCountSrc counts every read the status build does on its source.
type fleetCountSrc struct {
	slowSrc
	fleet atomic.Int32
}

func (f *fleetCountSrc) ActNowFleetScoped(context.Context, store.Scope) (store.ActNowFleet, error) {
	f.fleet.Add(1)
	return store.ActNowFleet{}, nil
}

// TestStatusRequestDoesNoPerRequestWork fails when a request of the status path reads the database or
// calls any health callback again. The loop is set to one hour, so after the first request (which builds
// the snapshot) every further read or callback comes from a request. In production the reverse proxy
// showed 0.3 to 0.6 s per request; the handler itself must cost microseconds (docs/SCALE.md, section 31).
func TestStatusRequestDoesNoPerRequestWork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &fleetCountSrc{slowSrc: slowSrc{hs: []store.HostStatus{{Name: "web1", ScanState: store.ScanNever, CoverageState: store.StateUnknown}}}}
	var cb atomic.Int32
	count := func() { cb.Add(1) }
	health := Health{
		DB:      func() vuln.DBStatus { count(); return vuln.DBStatus{} },
		Refresh: func(context.Context) (store.RefreshState, error) { count(); return store.RefreshState{}, nil },
		AuditOK: func() bool { count(); return true },
		Check:   func(string) store.HistoryCheckResult { count(); return store.HistoryCheckResult{} },
		Assets: func(context.Context, store.Scope, time.Time) (assetfeed.Counts, error) {
			count()
			return assetfeed.Counts{}, nil
		},
		Crypto: func(context.Context, store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error) {
			count()
			return store.CryptoFleet{}, store.CryptoRunInfo{}, nil
		},
	}
	h := HandlerSnapshot(ctx, time.Hour, 0, src, health, nil, []string{"default"})
	srv := httptest.NewServer(h) // the whole HTTP path, as the status listener serves it
	defer srv.Close()
	get := func() {
		t.Helper()
		resp, err := http.Get(srv.URL + "/api/v1/status")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	get() // builds the snapshot once
	reads, fleet, calls := src.reads.Load(), src.fleet.Load(), cb.Load()
	if reads != 1 || fleet != 1 || calls == 0 {
		t.Fatalf("first request: %d host reads, %d fleet reads, %d callbacks", reads, fleet, calls)
	}
	var worst time.Duration
	for i := 0; i < 200; i++ {
		t0 := time.Now()
		get()
		worst = max(worst, time.Since(t0))
	}
	if n := src.reads.Load(); n != reads {
		t.Errorf("requests read the host list %d times", n-reads)
	}
	if n := src.fleet.Load(); n != fleet {
		t.Errorf("requests read the fleet numbers %d times", n-fleet)
	}
	if n := cb.Load(); n != calls {
		t.Errorf("requests called the health callbacks %d times", n-calls)
	}
	t.Logf("200 requests over HTTP, slowest %v", worst)
}
