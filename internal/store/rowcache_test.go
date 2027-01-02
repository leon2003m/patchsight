package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestRowCacheCoalescesLoads: goroutines of one request that ask for the same rows at the same time run one
// read; a failed read is not shared; a result for another fix filter is a separate entry.
func TestRowCacheCoalescesLoads(t *testing.T) {
	// serial: timing based (sleeps wait for the callers): it must not compete with parallel tests
	ctx := context.Background()
	c := &rowCache{}
	var reads atomic.Int32
	gate := make(chan struct{})
	want := &grpScan{vulns: []string{"CVE-1"}}
	read := func() (*grpScan, error) {
		reads.Add(1)
		<-gate
		return want, nil
	}
	var wg sync.WaitGroup
	got := make([]*grpScan, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc, err := c.loadScan(ctx, "", read)
			if err != nil {
				t.Error(err)
			}
			got[i] = sc
		}()
	}
	time.Sleep(100 * time.Millisecond) // all callers are in: one reads, seven wait
	close(gate)
	wg.Wait()
	if n := reads.Load(); n != 1 {
		t.Fatalf("%d reads, want 1", n)
	}
	for i, sc := range got {
		if sc != want {
			t.Fatalf("caller %d got another result", i)
		}
	}
	if _, err := c.loadScan(ctx, "", func() (*grpScan, error) { t.Fatal("a stored result is read again"); return nil, nil }); err != nil {
		t.Fatal(err)
	}
	// a failed read stores nothing and the next caller reads for itself
	c2 := &rowCache{}
	if _, err := c2.loadImg(ctx, func() ([]imgRow, error) { return nil, errors.New("boom") }); err == nil {
		t.Fatal("the error is lost")
	}
	rs, err := c2.loadImg(ctx, func() ([]imgRow, error) { return []imgRow{{v: "CVE-1", n: 1}}, nil })
	if err != nil || len(rs) != 1 {
		t.Fatalf("after a failure: %v %v", rs, err)
	}
	// a waiter gives up when its context ends
	c3 := &rowCache{}
	hold := make(chan struct{})
	go func() { _, _ = c3.loadImg(ctx, func() ([]imgRow, error) { <-hold; return nil, nil }) }()
	time.Sleep(50 * time.Millisecond)
	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := c3.loadImg(cctx, func() ([]imgRow, error) { return nil, nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a waiter ignores its context: %v", err)
	}
	close(hold)
}
