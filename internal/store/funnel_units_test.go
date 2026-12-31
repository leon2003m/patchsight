package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// funnelOf1 returns the level 1 of the funnel for (scope, host filter): the stored units, and the live computation.
func funnelBoth(t *testing.T, s *Store, sc Scope, host string) (stored, live Funnel) {
	t.Helper()
	ctx := context.Background()
	f := CombinedFilter{FindingFilter: FindingFilter{Host: host}, Park: true}
	_, exc, fs, err := s.listCombinedPage(ctx, sc, funnelFilter(f), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	act, err := s.actCVEs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.funnelUpdates(ctx, fs, exc, act, &stored, true, FunnelPage{}); err != nil {
		t.Fatal(err)
	}
	if err := s.funnelUpdatesLive(ctx, fs, exc, act, &live); err != nil {
		t.Fatal(err)
	}
	return stored, live
}

func sameFunnelUnits(t *testing.T, what string, a, b Funnel) {
	t.Helper()
	if a.UpdateCount != b.UpdateCount || a.UpdateHosts != b.UpdateHosts || a.Cleanup != b.Cleanup || a.Truncated != b.Truncated {
		t.Errorf("%s: stored count %d hosts %d cleanup %d truncated %v, live count %d hosts %d cleanup %d truncated %v", what,
			a.UpdateCount, a.UpdateHosts, a.Cleanup, a.Truncated, b.UpdateCount, b.UpdateHosts, b.Cleanup, b.Truncated)
	}
	// units: the same set (the order of equal rows is not defined), and the list is the head of the order
	key := func(u FunnelUpdate) string {
		return strings.Join([]string{u.Host, u.Ecosystem, u.Package, u.Installed, u.FixedIn, u.Worst, u.KernelFamily, itoa(u.CVEs), itoa(b2i(u.Kernel))}, "\x1f")
	}
	ka, kb := []string{}, []string{}
	for _, u := range a.units {
		ka = append(ka, key(u))
	}
	for _, u := range b.units {
		kb = append(kb, key(u))
	}
	slices.Sort(ka)
	slices.Sort(kb)
	if !reflect.DeepEqual(ka, kb) {
		t.Errorf("%s: the units differ: stored %d, live %d", what, len(ka), len(kb))
		for i := 0; i < min(len(ka), len(kb)); i++ {
			if ka[i] != kb[i] {
				t.Errorf("first difference: stored %q live %q", ka[i], kb[i])
				break
			}
		}
	}
}

// The stored units give the units of the live computation, for the scopes and host filters of
// the funnel, on a world with inactive kernels, container hosts, assessments and images.
func TestFunnelUnitsEqualLive(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("b")} {
		for _, host := range []string{"", "h00", "h01", "h02", "h04", "nosuchhost"} {
			stored, live := funnelBoth(t, s, sc, host)
			sameFunnelUnits(t, sc.json()+" host "+host, stored, live)
			if host == "" && sc.All && stored.UpdateCount == 0 {
				t.Error("the world has no funnel unit: the test checks nothing")
			}
		}
	}
	bad, err := s.VerifyAggregates(context.Background())
	if err != nil || len(bad) > 0 {
		t.Fatalf("VerifyAggregates: %v %v", bad, err)
	}
}

var _ = sql.ErrNoRows
var _ = json.Marshal
