package assetfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type memCache struct {
	m   map[string]CVECacheEntry
	now *time.Time
}

func (c *memCache) GetCVECache(_ context.Context, cve string) (CVECacheEntry, error) {
	return c.m[cve], nil
}

var clock = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

func (c *memCache) PutCVECache(_ context.Context, cve string, known bool, p string) error {
	c.m[cve] = CVECacheEntry{Found: true, FetchedAt: *c.now, Known: known, Products: p}
	return nil
}

func (c *memCache) FailCVECache(_ context.Context, cve string) error {
	e := c.m[cve]
	e.Found, e.FailedAt = true, *c.now
	c.m[cve] = e
	return nil
}

const nvdBody = `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-1234","configurations":[{"nodes":[{"cpeMatch":[
 {"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*","versionStartIncluding":"1.20.0","versionEndExcluding":"1.25.0"},
 {"vulnerable":false,"criteria":"cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"},
 {"vulnerable":true,"criteria":"cpe:2.3:a:evil:web\\_server:2.4.1:*:*:*:*:*:*:*"}]}]}]}}]}`

func TestCVELookupCachesAndBacksOff(t *testing.T) {
	var hits atomic.Int32
	var failing atomic.Bool
	var gotQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotQuery.Store(r.URL.RawQuery)
		if failing.Load() {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte(nvdBody))
	}))
	defer srv.Close()
	now := clock
	cache := &memCache{m: map[string]CVECacheEntry{}, now: &now}
	l := &CVELookup{Cache: cache, URL: srv.URL, AllowHTTP: true, Now: func() time.Time { return now }, Gap: time.Nanosecond}

	info, err := l.Lookup(context.Background(), "CVE-2026-1234")
	if err != nil || !info.Known || len(info.Products) != 2 {
		t.Fatalf("%+v %v", info, err)
	}
	if q, _ := gotQuery.Load().(string); !strings.Contains(q, "cveId=CVE-2026-1234") {
		t.Errorf("query %q", q)
	}
	if p := info.Products[0]; p.Product != "nginx" || p.Vendor != "f5" || len(p.Ranges) != 1 || p.Ranges[0] != ">= 1.20.0 < 1.25.0" {
		t.Errorf("product %+v", p)
	}
	if p := info.Products[1]; p.Product != "web_server" || p.Ranges[0] != "= 2.4.1" {
		t.Errorf("product %+v", p)
	}
	// within 24h: served from the cache
	now = clock.Add(23 * time.Hour)
	if _, err := l.Lookup(context.Background(), "CVE-2026-1234"); err != nil || hits.Load() != 1 {
		t.Fatalf("cache not used: hits %d err %v", hits.Load(), err)
	}
	// after 24h a failing refresh falls back to the old answer and backs off for 30 minutes
	now = clock.Add(25 * time.Hour)
	failing.Store(true)
	if info, err := l.Lookup(context.Background(), "CVE-2026-1234"); err != nil || !info.Known {
		t.Fatalf("stale fallback: %+v %v", info, err)
	}
	h := hits.Load()
	now = now.Add(10 * time.Minute)
	if _, err := l.Lookup(context.Background(), "CVE-2026-1234"); err != nil || hits.Load() != h {
		t.Fatalf("no backoff: hits %d (was %d) err %v", hits.Load(), h, err)
	}
	// an unknown CVE that failed: error, and no new request within the backoff
	h = hits.Load()
	if _, err := l.Lookup(context.Background(), "CVE-2026-9999"); err == nil {
		t.Fatal("failure not reported")
	}
	if _, err := l.Lookup(context.Background(), "CVE-2026-9999"); err == nil || hits.Load() != h+1 {
		t.Fatalf("backoff: hits %d (was %d) err %v", hits.Load(), h, err)
	}
	if _, err := (&CVELookup{}).Lookup(context.Background(), "CVE-2026-1"); err != ErrNVDOff {
		t.Errorf("off: %v", err)
	}
	if _, err := l.Lookup(context.Background(), "not-a-cve"); err == nil {
		t.Error("invalid id accepted")
	}
}

func TestCVELookupUnknownCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()
	n := clock
	l := &CVELookup{Cache: &memCache{m: map[string]CVECacheEntry{}, now: &n}, URL: srv.URL, AllowHTTP: true, Now: func() time.Time { return clock }, Gap: time.Nanosecond}
	info, err := l.Lookup(context.Background(), "CVE-2030-0001")
	if err != nil || info.Known || len(info.Products) != 0 {
		t.Fatalf("%+v %v", info, err)
	}
}
