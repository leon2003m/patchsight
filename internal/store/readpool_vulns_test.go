package store

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestVulnsPageOnSmallReadPools: the /vulns list reads in several goroutines (listVulns, the keyed sorts).
// With a read pool of 1 or 2 connections a goroutine that holds a connection (an open result set) while it
// waits for another would hang the page. Every call has a timeout and the test a watchdog that dumps the
// goroutines; the results must equal those of the writer handle.
func TestVulnsPageOnSmallReadPools(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	s.SetClock(func() time.Time { return time.Now().Add(72 * time.Hour) })
	defer s.SetClock(time.Now)
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: "CVE-2026-0003", State: AssessNotAffected, Justification: "vulnerable_code_not_present", Note: "n", ExpiryDays: 30}); err != nil {
		t.Fatalf("assess: %v", err)
	}
	hosts := []string{"h01", "h02", "h03", "h04"}
	type call struct {
		name    string
		sc      Scope
		f       CombinedFilter
		cveView bool
		off     int
	}
	var calls []call
	add := func(name string, sc Scope, f CombinedFilter) {
		f.Park = true
		calls = append(calls, call{name + " cve", sc, f, true, 0}, call{name + " findings", sc, f, false, 0})
	}
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		add("default", sc, CombinedFilter{})
		add("q", sc, CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}})
		add("q-short", sc, CombinedFilter{FindingFilter: FindingFilter{Query: "li"}})
		add("subnet", sc, CombinedFilter{FindingFilter: FindingFilter{Hosts: hosts}})
		add("severity", sc, CombinedFilter{FindingFilter: FindingFilter{Severity: "HIGH"}})
		add("now", sc, CombinedFilter{Priority: TierNow})
		add("fix", sc, CombinedFilter{Fix: FixAvailable})
		add("parked", sc, CombinedFilter{Fix: FixParked})
		add("host", sc, CombinedFilter{Location: LocHost})
		add("container", sc, CombinedFilter{Location: LocContainer})
		for _, k := range []string{SortFix, SortStatus, SortVex, SortWhyNow} {
			for _, d := range []bool{false, true} {
				add(fmt.Sprintf("sort %s %v", k, d), sc, CombinedFilter{Sort: k, Desc: d})
				add(fmt.Sprintf("sort %s %v q", k, d), sc, CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}, Sort: k, Desc: d})
			}
		}
	}
	calls = append(calls, call{"offset", AllScope, CombinedFilter{Sort: SortStatus}, false, 3}, call{"offset-cve", AllScope, CombinedFilter{}, true, 3})
	type result struct {
		gl CVEGroupList
		cl CombinedList
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	do := func(st *Store, c call) (result, error) {
		defer func() { last.Store(time.Now().UnixNano()) }()
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if c.cveView {
			gl, err := st.ListCVEPage(cctx, c.sc, c.f, CVESpec{Offset: c.off, Limit: 5})
			return result{gl: gl}, err
		}
		gl, cl, err := st.ListFindingsPage(cctx, c.sc, c.f, c.off, 4)
		return result{gl: gl, cl: cl}, err
	}
	want := make([]result, len(calls))
	for i, c := range calls {
		r, err := do(s, c)
		if err != nil {
			t.Fatalf("writer %s: %v", c.name, err)
		}
		want[i] = r
	}
	// the watchdog fires when no call has finished for stall: a slow runner that keeps making progress
	// is not a hang
	const stall = 2 * time.Minute
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Second):
				if time.Since(time.Unix(0, last.Load())) > stall {
					_ = pprof.Lookup("goroutine").WriteTo(os.Stderr, 1)
					fmt.Fprintln(os.Stderr, "WATCHDOG: the page hangs on a small read pool")
					os.Exit(2)
				}
			}
		}
	}()
	check := func(c call, got, want result) error {
		if !reflect.DeepEqual(got, want) {
			return fmt.Errorf("%s differs from the writer:\n pool   %+v\n writer %+v", c.name, got, want)
		}
		return nil
	}
	for _, conns := range []int{1, 2} {
		pool, err := OpenReadPool(s, conns)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.Close() })
		if conns == 1 {
			for i, c := range calls {
				got, err := do(pool, c)
				if err != nil {
					t.Fatalf("pool %d %s: %v", conns, c.name, err)
				}
				if err := check(c, got, want[i]); err != nil {
					t.Fatalf("pool %d: %v", conns, err)
				}
			}
		} else {
			var wg sync.WaitGroup
			errs := make(chan error, 16*len(calls))
			for g := 0; g < 16; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					for k := range calls {
						i := (k + g*7) % len(calls)
						got, err := do(pool, calls[i])
						if err == nil {
							err = check(calls[i], got, want[i])
						}
						if err != nil {
							errs <- fmt.Errorf("pool %d %s: %v", conns, calls[i].name, err)
							return
						}
					}
				}(g)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(strings.TrimSpace(err.Error()))
			}
		}
	}
}
