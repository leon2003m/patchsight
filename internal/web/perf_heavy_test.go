package web

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"patchsight/internal/store"
)

// TestPerfHeavyPagesDoNotStarveTheFrontPage runs the large pages (packages, proposals, vulnerabilities, hosts,
// trends in every range, open on a day) from several clients at once, some of them leaving after 100 ms
// (the browser that reloads), and times the front page meanwhile. It fails when the p95 of the front page is
// above 1 second, or when a client got a server error that is not the busy or time limit answer (503).
//
// It needs PW_PERF=1 and PW_SCALE_DB, the path of a COPY of a pw-scalegen database with history (the
// approve requests of other tests write; this one only reads). PW_PERF_SECONDS is the run time (default 15).
// docs/SCALE.md, section 30.
func TestPerfHeavyPagesDoNotStarveTheFrontPage(t *testing.T) {
	path := os.Getenv("PW_SCALE_DB")
	if os.Getenv("PW_PERF") == "" || path == "" {
		t.Skip("set PW_PERF=1 and PW_SCALE_DB (a copy of a pw-scalegen database with history)")
	}
	secs := 15
	if v, err := strconv.Atoi(os.Getenv("PW_PERF_SECONDS")); err == nil && v > 0 {
		secs = v
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	e := perfProposalsServer(t, st, time.Second)
	heavy := []string{"/packages?per=500", "/packages?sort=cves&per=500", "/packages?sort=name&per=500", "/packages?q=lib&per=500",
		"/proposals?per=500", "/proposals?sort=state&per=500", "/vulns", "/hosts",
		"/history/trends", "/history/trends?range=365d", "/history/trends?range=all", "/history/day", "/history/day?date=2026-06-01"}
	var mu sync.Mutex
	front := []time.Duration{}
	byPath := map[string][]time.Duration{}
	var bad []string
	req := func(ctx context.Context, p string) (int, time.Duration) {
		r := httptest.NewRequest("GET", p, nil).WithContext(ctx)
		r.Host = "pw.test"
		for k, v := range viewer {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		t0 := time.Now()
		e.h.ServeHTTP(w, r)
		return w.Code, time.Since(t0)
	}
	end := time.Now().Add(time.Duration(secs) * time.Second)
	var wg sync.WaitGroup
	for c := 0; c < 6; c++ { // patient clients
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := c; time.Now().Before(end); i++ {
				p := heavy[i%len(heavy)]
				code, d := req(context.Background(), p)
				mu.Lock()
				byPath[p] = append(byPath[p], d)
				if code != 200 && code != 503 {
					bad = append(bad, fmt.Sprintf("%s: %d", p, code))
				}
				mu.Unlock()
			}
		}()
	}
	for c := 0; c < 3; c++ { // clients that leave after 100 ms and ask again
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := c + 7; time.Now().Before(end); i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				req(ctx, heavy[i%len(heavy)])
				cancel()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for time.Now().Before(end) {
			code, d := req(context.Background(), "/")
			mu.Lock()
			front = append(front, d)
			if code != 200 {
				bad = append(bad, fmt.Sprintf("/: %d", code))
			}
			mu.Unlock()
			time.Sleep(50 * time.Millisecond)
		}
	}()
	wg.Wait()
	p95 := func(ds []time.Duration) time.Duration {
		if len(ds) == 0 {
			return 0
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[min(len(ds)-1, (len(ds)*95+99)/100-1)]
	}
	for _, p := range heavy {
		t.Logf("%-34s n=%3d p95 %v", p, len(byPath[p]), p95(byPath[p]).Round(time.Millisecond))
	}
	f := p95(front)
	t.Logf("front page n=%d p95 %v max %v", len(front), f.Round(time.Millisecond), front[len(front)-1].Round(time.Millisecond))
	if f > time.Second {
		t.Errorf("front page p95 %v under heavy load, limit 1s", f)
	}
	for _, b := range bad {
		t.Errorf("unexpected answer %s", b)
	}
}
