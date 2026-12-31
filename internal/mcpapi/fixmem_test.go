package mcpapi

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// fixColdAllocLimit is the most that a cold all-hosts computation of the small
// perf fleet may allocate. It is about twice what the compact code needs (17 MiB),
// so noise does not trip it, but a return to one copy of the findings per container
// (51 MiB) does.
const fixColdAllocLimit = 32 << 20

// A cold list_fix_actions on the small fleet allocates a bounded amount. The big
// fleet is measured by TestPerfFixActionsFleet; this test catches a regression
// without it.
func TestFixColdAllocationBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a fleet")
	}
	if raceEnabled {
		t.Skip("the race detector inflates allocations; the limit applies only without -race")
	}
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/f.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	if _, err := perffix.Build(ctx, st, perffix.Small()); err != nil {
		t.Fatal(err)
	}
	s := &server{o: Options{Store: st, Rank: hashRank{}}, now: time.Now}
	// one warm-up call: caches of the store and the first use of every code path
	if _, err := s.computeFixSnapshot(ctx, Caller{Scope: store.AllScope}, store.FixCandidatesQuery{}); err != nil {
		t.Fatal(err)
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	sn, err := s.computeFixSnapshot(ctx, Caller{Scope: store.AllScope}, store.FixCandidatesQuery{})
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	got := m1.TotalAlloc - m0.TotalAlloc
	rows := 0
	for _, h := range sn.hosts {
		rows += h.count(map[string]bool{BucketDoNow: true, BucketMatters: true, BucketBackground: true}, nil)
	}
	t.Logf("cold all-hosts call: %d rows, allocated %.1f MiB (limit %d MiB)", rows, float64(got)/(1<<20), fixColdAllocLimit>>20)
	if rows < 1000 {
		t.Fatalf("only %d rows: the fleet is too small to measure", rows)
	}
	if got > fixColdAllocLimit {
		t.Fatalf("a cold all-hosts call allocated %d MiB, the limit is %d MiB", got>>20, fixColdAllocLimit>>20)
	}
}

// The cache holds at most fixCacheEntries snapshots and fixCacheBytes bytes: the
// oldest go first, and one snapshot that is larger than the bound is not kept.
func TestFixCacheBounded(t *testing.T) {
	var c fixCache
	mk := func(hosts int, age time.Duration) *fixSnap {
		sn := &fixSnap{at: time.Now().Add(-age), hosts: map[string]*fixHostState{}}
		for i := 0; i < hosts; i++ {
			sn.hosts[fmt.Sprint(i)] = &fixHostState{}
		}
		return sn
	}
	for i := 0; i < 20; i++ {
		c.store(string(rune('a'+i)), mk(10, time.Duration(20-i)*time.Millisecond))
	}
	if len(c.m) > fixCacheEntries {
		t.Fatalf("%d entries, the bound is %d", len(c.m), fixCacheEntries)
	}
	if c.m["t"] == nil {
		t.Fatal("the newest entry was evicted")
	}
	c = fixCache{}
	small := fixCacheBytes / fixHostBytes / 3 // three of these fit the byte bound
	for i := 0; i < 5; i++ {
		c.store(string(rune('a'+i)), mk(small, time.Duration(5-i)*time.Millisecond))
	}
	total := 0
	for _, e := range c.m {
		total += e.bytes()
	}
	if total > fixCacheBytes {
		t.Fatalf("cache holds %d bytes, the bound is %d", total, fixCacheBytes)
	}
	if c.m["e"] == nil || c.m["a"] != nil {
		t.Fatalf("the oldest entry must go first, got %d entries", len(c.m))
	}
	c.store("big", mk(fixCacheBytes/fixHostBytes+1, 0))
	if c.m["big"] != nil {
		t.Fatal("a snapshot larger than the bound was kept")
	}
}

// A fleet that is larger than the design allows gets a clear error, not an
// out-of-memory kill; one host at a time still works.
func TestFixTooLargeIsClearError(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/f.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fl, err := perffix.Build(ctx, st, perffix.Config{Hosts: 4, Seed: 3, MinPkgs: 60, MaxPkgs: 100, MinFind: 30, MaxFind: 60, DockerShare: 0.9, Images: 2, MinImgFind: 5, MaxImgFind: 10})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{o: Options{Store: st, Rank: hashRank{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, now: time.Now}
	call := func(in listFixActionsIn) error {
		_, _, err := s.listFixActions(Caller{Scope: store.AllScope})(ctx, nil, in)
		return err
	}
	if err := call(listFixActionsIn{}); err != nil {
		t.Fatal(err)
	}
	oldHost, oldImg := store.FixMaxHostFindings, store.FixMaxImageFindings
	t.Cleanup(func() { store.FixMaxHostFindings, store.FixMaxImageFindings = oldHost, oldImg })
	store.FixMaxHostFindings = 20
	s.fix = fixCache{} // the cache must not hide the limit
	err = call(listFixActionsIn{})
	if err == nil || !strings.Contains(err.Error(), "too many open findings") || strings.Contains(err.Error(), "internal") {
		t.Fatalf("want a clear too-many-findings error, got %v", err)
	}
	store.FixMaxHostFindings, store.FixMaxImageFindings = oldHost, 3
	if err = call(listFixActionsIn{}); err == nil || !strings.Contains(err.Error(), "too many open findings") {
		t.Fatalf("image findings: want a clear error, got %v", err)
	}
	store.FixMaxImageFindings = oldImg
	if err = call(listFixActionsIn{Host: fl.SampleHost}); err != nil {
		t.Fatalf("one host must work: %v", err)
	}
}
